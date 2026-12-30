//! Adding and removing recipients end to end: through the catalog, the
//! runs that publish, and the destinations on disk.

use super::*;
use crate::{
    engine::{
        catalog_pages::head::unauthenticated_slots,
        create::{CreateBackupRequest, created as create},
        recover::{Recovered, Recovery},
        restore::{RestoreOptions, restore, select},
        run::{IgnoreRules, RunBackupRequest, run},
        testing::{TempRoot, namespace_dir},
    },
    utils::{chunk::PackKeyWrap, crypto::content_keypair, recipient::Reference},
};
use rusqlite::{Connection, params};
use std::{fs, path::PathBuf, sync::Arc};
use x25519_dalek::{PublicKey, StaticSecret};

/// The phrases of the recipients the tests add.
pub(crate) const PHRASE_B: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
pub(crate) const PHRASE_C: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";

pub(crate) struct Fixture {
    pub(crate) tmp: TempRoot,
    pub(crate) cfg: PathBuf,
    pub(crate) src: PathBuf,
    pub(crate) dests: Vec<PathBuf>,
    pub(crate) phrase: String,
}

pub(crate) fn mnemonic(phrase: &str) -> Result<Mnemonic> {
    Ok(Mnemonic::parse_in_normalized(Language::English, phrase)?)
}

/// The keypair of a recipient's phrase.
pub(crate) fn keypair(phrase: &str) -> Result<(StaticSecret, PublicKey)> {
    content_keypair(&mnemonic(phrase)?)
}

pub(crate) fn string_of(phrase: &str) -> Result<String> {
    Ok(recipient_string(&keypair(phrase)?.1))
}

/// A phrase given as an answer.
pub(crate) fn given(phrase: &str) -> AskPhrase {
    let phrase = Zeroizing::new(phrase.to_string());
    Box::new(move || Ok(phrase))
}

impl Fixture {
    /// A backup `t` of a source with two files at two disks, run once.
    pub(crate) async fn new() -> Result<Self> {
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(src.join("dir"))?;
        fs::write(src.join("a.txt"), b"the first file")?;
        let long: Vec<u8> = (0..200_000_u32).map(|n| (n % 251) as u8).collect();
        fs::write(src.join("dir").join("b.bin"), long)?;
        let dests: Vec<PathBuf> = (0..2)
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

    /// Run the backup with its cached keys.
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
        Ok(self
            .catalog()?
            .recipient(&keypair(phrase)?.1)?
            .context("not a recipient")?
            .id)
    }

    /// How many live keys have no wrap for the recipient `id`, and how many
    /// wraps it has.
    pub(crate) fn wraps(&self, id: i64) -> Result<(i64, i64)> {
        Ok(self.raw()?.query_row(
            "SELECT (SELECT count(*) FROM Keys AS k WHERE k.retired = 0 AND NOT EXISTS (
                        SELECT 1 FROM KeyWraps AS w
                        WHERE w.key_id = k.key_id AND w.recipient_id = ?1)),
                    (SELECT count(*) FROM KeyWraps WHERE recipient_id = ?1)",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    /// `count` more live keys, each wrapped to the founding recipient, as
    /// a long history of runs leaves them.
    pub(crate) fn more_keys(&self, count: usize) -> Result<()> {
        let founding = self.catalog()?.public_key()?;
        let mut conn = self.raw()?;
        let tx = conn.transaction()?;
        for _ in 0..count {
            let sealer = crate::utils::chunk::Sealer::new();
            let PackKeyWrap {
                key_id,
                wrapped,
                ephemeral_public_key,
            } = sealer.wrap_key(&founding)?;
            let id: i64 = tx.query_row(
                "INSERT INTO Keys (ident, kind) VALUES (?1, 'pack') RETURNING key_id",
                [key_id.as_slice()],
                |row| row.get(0),
            )?;
            tx.execute(
                "INSERT INTO KeyWraps (key_id, recipient_id, ephemeral_public_key, wrapped)
                 VALUES (?1, 1, ?2, ?3)",
                params![id, ephemeral_public_key.as_slice(), wrapped],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The newest head at destination `index`, as its bytes.
    pub(crate) fn newest_head(&self, index: usize) -> Result<Vec<u8>> {
        Ok(fs::read(self.newest_head_path(index)?)?)
    }

    /// Where the newest head at destination `index` is.
    pub(crate) fn newest_head_path(&self, index: usize) -> Result<PathBuf> {
        let heads = namespace_dir(self.dest(index)?)?.join("heads");
        fs::read_dir(&heads)?
            .map(|entry| Ok(entry?.path()))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .max_by_key(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.parse::<u64>().ok())
            })
            .context("no head")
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
    let keys = wkey::cached_keys(cfg, "t")?;
    run(RunBackupRequest {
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
        naming_key: keys.naming_key.clone(),
        catalog_key: keys.catalog_key.clone(),
        lock: CatalogLock::try_acquire(cfg, "t")?,
    })
    .await?;
    Ok(())
}

/// The phrases a test sees asked for.
type Asked = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// Whether the head `bytes` carries a slot that opens with the private key
/// of `phrase` to the keys of the backup of `reference`.
pub(crate) fn has_slot_for(bytes: &[u8], phrase: &str, reference: &str) -> Result<bool> {
    let reference = Reference::parse(reference)?;
    let namespace = Namespace::of(reference.public_key());
    let (private, _) = keypair(phrase)?;
    Ok(unauthenticated_slots(bytes)?.iter().any(|slot| {
        slot.open(&private, &namespace)
            .is_ok_and(|keys| reference.matches(&keys.naming_key, keys.catalog_key.as_bytes()))
    }))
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
            recovery
                .recover_recipient(
                    &from.to_string_lossy(),
                    reference,
                    None,
                    tell,
                    crate::engine::recover::CONFIRMED,
                )
                .await
        }
        None => {
            recovery
                .recover(
                    &from.to_string_lossy(),
                    None,
                    tell,
                    crate::engine::recover::CONFIRMED,
                )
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
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)?;
    let report = restore(
        selection,
        &mnemonic,
        &RestoreOptions {
            temp_dir: None,
            into: out.to_path_buf(),
            overwrite: false,
            wider_modes: false,
        },
    )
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

    assert_eq!(
        *asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        vec![fx.phrase.clone(), PHRASE_B.to_string()]
    );
    // Each restores from its own catalog and its own key cache, and the
    // bytes are the source's.
    for (cfg, out, phrase) in [
        (&for_a, fx.tmp.path().join("out-a"), fx.phrase.as_str()),
        (&for_b, fx.tmp.path().join("out-b"), PHRASE_B),
    ] {
        let (a, b) = restored(&fx, cfg, &out, None, phrase).await?;
        assert_eq!((a, b), (first.clone(), second.clone()));
        assert!(wkey::wkey_path(cfg, "t").is_file());
    }
    Ok(())
}

#[tokio::test]
async fn a_recipient_recovers_the_exact_catalog_with_a_reference() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let report = crate::engine::verify::verify(&fx.cfg, "t", None, None).await?;
    let code = report
        .heads
        .first()
        .and_then(|head| head.catalog_code)
        .context("no confirmed code")?;
    fx.run().await?;

    let cfg = fx.tmp.path().join("recipient-exact");
    crate::engine::create::make_config_dir(&cfg)?;
    let recovered = Recovery::begin(&cfg, "t")?
        .recover_recipient(
            &fx.dest(0)?.to_string_lossy(),
            &added.reference,
            crate::engine::recover::Selection {
                exactly: Some(code),
                ..Default::default()
            },
            || Ok(Zeroizing::new(PHRASE_B.to_string())),
            |trusted| {
                assert!(!trusted.ask);
                assert!(matches!(trusted.witnesses.as_slice(), [witness]
                if matches!(witness.seen, crate::engine::recover::Witnessed::Newer(3))));
                Ok(true)
            },
        )
        .await?;
    assert_eq!((recovered.generation, recovered.newer), (2, Some(3)));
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
    assert_eq!((recovered.version, recovered.generation), (2, 2));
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
    let unrelated = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon about";
    refused(
        recover(&cfg, fx.dest(1)?, &added.reference, unrelated).await,
        "running again will not help with a different backup's phrase",
    )?;
    // A reference that commits to other keys than the destination offers:
    // a slot sealed to this phrase cannot make them match.
    let forged = Reference::of(&Identity {
        public_key: fx.catalog()?.public_key()?,
        naming_key: Zeroizing::new([3; 32]),
        catalog_key: crate::utils::tag::CatalogKey::from(Zeroizing::new([4; 32])),
    })
    .to_string();
    refused(
        recover(&cfg, fx.dest(1)?, &forged, PHRASE_B).await,
        "do not match the reference",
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
    let wrong = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo";
    let unrelated = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon about";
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
        fx.add(PHRASE_B, wrong),
        "enter the complete phrase, all its words in order",
    )?;
    for phrase in [unrelated, PHRASE_B] {
        refused(
            fx.add(PHRASE_B, phrase),
            "Incorrect mnemonic for backup \"t\". Use an active recipient's phrase",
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
    let reference = reference(&fx.cfg, "t", &fx.catalog()?)?.context("no key cache")?;
    refused(
        add((&fx.cfg, "t"), &reference, not_asked(), &|_| {}),
        "This is a backup reference, not a recipient string",
    )?;
    refused(
        add((&fx.cfg, "t"), "backup-recipient-00", not_asked(), &|_| {}),
        "A recipient string is 89 characters long",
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
/// could not open: it is refused before the phrase is asked for. One that an
/// earlier release added can be removed.
#[tokio::test]
async fn a_recipient_whose_phrase_could_not_open_the_backup_is_not_added() -> Result<()> {
    let backup = Fixture::new().await?;
    let mut bytes = keypair(PHRASE_B)?.1.to_bytes();
    bytes[31] |= 0x80;
    let other_spelling = PublicKey::from(bytes);
    let string = recipient_string(&other_spelling);
    let not_asked: AskPhrase = Box::new(|| bail!("the phrase was asked for"));
    refused(
        add((&backup.cfg, "t"), &string, not_asked, &|_| {}),
        "was not made by `backup recipient`",
    )?;
    assert!(backup.catalog()?.recipient(&other_spelling)?.is_none());

    // Why: what is wrapped to that spelling does not open with the phrase.
    let (wrapped, ephemeral) = crate::utils::crypto::encrypt(&[7; 32], &other_spelling, b"test")?;
    let (private, _) = keypair(PHRASE_B)?;
    assert!(crate::utils::crypto::unwrap_key(&wrapped, &ephemeral, &private, b"test").is_err());

    // As 0.5.5 and earlier left it on record.
    {
        let keys = wkey::cached_keys(&backup.cfg, "t")?;
        let (_lock, catalog, _) = locked(&backup.cfg, "t")?;
        let slot = Slot::seal(
            &other_spelling,
            &keys.naming_key,
            &keys.catalog_key,
            &Namespace::of(&catalog.public_key()?),
        )?;
        let begun = catalog.begin_adding(&other_spelling, &slot.0)?;
        let unlocked = unlock(&catalog, &mnemonic(&backup.phrase)?, "t")?;
        assert!(rewrap(&catalog, &unlocked, begun.id(), &|_| {})? > 0);
        catalog.activate(begun.id())?;
    }
    assert_eq!(
        backup
            .catalog()?
            .recipient(&other_spelling)?
            .map(|row| row.state),
        Some(RecipientState::Active)
    );
    assert_eq!(remove((&backup.cfg, "t"), &string)?.string, string);
    assert!(backup.catalog()?.recipient(&other_spelling)?.is_none());
    // The right string of the same phrase is added.
    backup.add(PHRASE_B, &backup.phrase)?;
    Ok(())
}

/// An add stopped once its row is made, or after any page of keys, goes on
/// when it is given again: in the end every live key has exactly one wrap
/// for the recipient, and the pages never held more than [`PAGE`] keys.
#[tokio::test]
async fn an_add_stopped_at_each_point_resumes() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.more_keys(3 * PAGE)?;
    let live: i64 =
        fx.raw()?
            .query_row("SELECT count(*) FROM Keys WHERE retired = 0", [], |row| {
                row.get(0)
            })?;
    for stop in [Stop::Begun, Stop::Pages(1), Stop::Pages(3), Stop::Wrapped] {
        STOP_AT.set(Some(stop));
        refused(
            fx.add(PHRASE_B, &fx.phrase),
            &format!("stopped at {stop:?}"),
        )?;
        let id = fx.recipient_id(PHRASE_B)?;
        let (missing, wrapped) = fx.wraps(id)?;
        assert_eq!(missing + wrapped, live, "{stop:?}");
        assert_eq!(
            fx.catalog()?
                .recipient(&keypair(PHRASE_B)?.1)?
                .map(|it| it.state),
            Some(RecipientState::Adding)
        );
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
    let (b, b_public) = keypair(PHRASE_B)?;
    let (c, _) = keypair(PHRASE_C)?;
    let catalog = fx.catalog()?;
    for key_id in 1..=live {
        let theirs = catalog.pack_key_wrap(key_id, &b_public)?;
        PackKey::unwrap(&theirs, &b)?;
        assert!(PackKey::unwrap(&theirs, &c).is_err());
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
        .query_row("SELECT max(key_id) FROM Keys", [], |row| row.get(0))?;
    fs::write(fx.src.join("new.txt"), b"written while B is being added")?;
    fx.run().await?;
    let (new_keys, wrapped_to_b): (i64, i64) = fx.raw()?.query_row(
        "SELECT count(*), count(w.key_id) FROM Keys AS k
         LEFT JOIN KeyWraps AS w ON w.key_id = k.key_id AND w.recipient_id = ?2
         WHERE k.key_id > ?1",
        params![before, id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert!(new_keys > 0);
    assert_eq!(new_keys, wrapped_to_b);
    // The heads published meanwhile carry no slot for B.
    let reference = reference(&fx.cfg, "t", &fx.catalog()?)?.context("no key cache")?;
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

/// After an add, no pack object changes, the next run publishes at both
/// disks a head with the recipient's slot, which opens to the keys of the
/// reference, and catalog objects wrapped to both recipients.
#[tokio::test]
async fn an_add_is_published_with_the_slot_and_sends_no_pack_again() -> Result<()> {
    let fx = Fixture::new().await?;
    let packs = [fx.packs(0)?, fx.packs(1)?];
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    assert_eq!(fx.packs(0)?, packs[0]);
    for index in 0..2 {
        assert!(!has_slot_for(
            &fx.newest_head(index)?,
            PHRASE_B,
            &added.reference
        )?);
    }
    fx.run().await?;
    for (index, before) in packs.iter().enumerate() {
        assert_eq!(&fx.packs(index)?, before);
        let head = fx.newest_head(index)?;
        assert_eq!(head.len(), 146 + 186);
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
        .query_row("SELECT max(key_id) FROM Keys", [], |row| row.get(0))?;
    assert!(has_slot_for(&fx.newest_head(1)?, PHRASE_B, &reference)?);

    // Stopped once its state is set: the next attempt finds it and goes on.
    STOP_AT.set(Some(Stop::Removing));
    refused(remove((&fx.cfg, "t"), &added.string), "stopped at Removing")?;
    assert_eq!(
        fx.catalog()?
            .recipient(&keypair(PHRASE_B)?.1)?
            .map(|row| row.state),
        Some(RecipientState::Removing)
    );
    // A run meanwhile wraps nothing new to it, and publishes without its
    // slot.
    fs::write(fx.src.join("later.txt"), b"written after B was removed")?;
    fx.run().await?;
    assert!(!has_slot_for(&fx.newest_head(1)?, PHRASE_B, &reference)?);
    let new_keys: Vec<i64> = fx
        .raw()?
        .prepare("SELECT key_id FROM Keys WHERE key_id > ?1")?
        .query_map([last_key], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    assert_ne!(new_keys, Vec::<i64>::new());
    for key_id in &new_keys {
        assert!(
            fx.catalog()?
                .pack_key_wrap(*key_id, &keypair(PHRASE_B)?.1)
                .is_err()
        );
    }

    // The removal finished by the same command, and the rows are gone.
    let removed = remove((&fx.cfg, "t"), &added.string)?;
    assert_eq!(removed.string, added.string);
    assert!(fx.catalog()?.recipient(&keypair(PHRASE_B)?.1)?.is_none());
    assert_eq!(
        fx.raw()?.query_row(
            "SELECT count(*) FROM KeyWraps WHERE recipient_id = ?1",
            [id],
            |row| row.get::<_, i64>(0)
        )?,
        0
    );
    fx.catalog()?.check()?;

    // The founding recipient cannot be removed.
    refused(
        remove((&fx.cfg, "t"), &string_of(&fx.phrase)?),
        "This is the founding recipient",
    )?;
    // One that is not a recipient at all.
    refused(
        remove((&fx.cfg, "t"), &string_of(PHRASE_C)?),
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
    remove((&fx.cfg, "t"), &added.string)?;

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
const UNRELATED: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                         abandon abandon about";

/// A removal stopped once its state is set, after a page of wraps, or once
/// every wrap is gone, goes on when it is given again: the catalog checks at
/// every stop, the wraps only go, and in the end the row and every wrap of
/// it are gone. A recipient whose add was stopped is removed the same way,
/// which abandons the add.
#[tokio::test]
async fn a_removal_stopped_at_each_point_resumes() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.more_keys(3 * PAGE)?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    let id = fx.recipient_id(PHRASE_B)?;
    let mut left = fx.wraps(id)?.1;
    assert!(left > i64::try_from(2 * PAGE)?);
    for stop in [
        Stop::Removing,
        Stop::Pages(1),
        Stop::Pages(2),
        Stop::Cleared,
    ] {
        STOP_AT.set(Some(stop));
        refused(
            remove((&fx.cfg, "t"), &added.string),
            &format!("stopped at {stop:?}"),
        )?;
        assert_eq!(
            fx.catalog()?
                .recipient(&keypair(PHRASE_B)?.1)?
                .map(|row| row.state),
            Some(RecipientState::Removing),
            "{stop:?}"
        );
        let now = fx.wraps(id)?.1;
        match stop {
            Stop::Removing => assert_eq!(now, left),
            Stop::Cleared => assert_eq!(now, 0),
            _ => assert!(now < left, "{stop:?}: {now} of {left}"),
        }
        left = now;
        fx.catalog()?.check()?;
    }
    remove((&fx.cfg, "t"), &added.string)?;
    assert!(fx.catalog()?.recipient(&keypair(PHRASE_B)?.1)?.is_none());

    // An add stopped half-way, then removed: the row and its wraps go.
    STOP_AT.set(Some(Stop::Pages(1)));
    refused(fx.add(PHRASE_C, &fx.phrase), "stopped at Pages(1)")?;
    let c = fx.recipient_id(PHRASE_C)?;
    assert!(fx.wraps(c)?.1 > 0);
    remove((&fx.cfg, "t"), &string_of(PHRASE_C)?)?;
    assert!(fx.catalog()?.recipient(&keypair(PHRASE_C)?.1)?.is_none());
    assert_eq!(fx.wraps(c)?.1, 0);
    fx.catalog()?.check()?;
    Ok(())
}

/// A publication stopped once its bytes are kept, then an add: the
/// activation gives the pending attempts up (they were sealed without the
/// recipient), and the next run publishes afresh with its slot everywhere.
#[tokio::test]
async fn an_add_gives_up_a_pending_publication() -> Result<()> {
    use crate::engine::publish::paged_testing::{Event, with_hook};

    let fx = Fixture::new().await?;
    fs::write(fx.src.join("more.txt"), b"a change to publish")?;
    let ran = with_hook(
        |event| {
            anyhow::ensure!(event != Event::Kept, "stopped after keep");
            Ok(())
        },
        fx.run(),
    )
    .await;
    refused(ran, "stopped after keep")?;
    assert_eq!(fx.catalog()?.pending_paged_publications()?.len(), 2);

    let added = fx.add(PHRASE_B, &fx.phrase)?;
    assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
    fx.run().await?;
    assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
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
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(1)?, &away)?;
    fx.run().await?;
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

/// A slot changed at the destination is refused before anything is staged:
/// a byte of it flipped opens for nobody, and a slot sealed to the phrase
/// with other keys, as anyone who can write there can make one, does not
/// match the reference. With the head put back, the recovery goes ahead.
#[tokio::test]
async fn a_slot_tampered_with_at_the_destination_is_refused() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let path = fx.newest_head_path(1)?;
    let bytes = fs::read(&path)?;
    // The one slot, just before the tag.
    let at = bytes.len() - 32 - 186;
    let write = |bytes: &[u8]| -> Result<()> {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(fs::write(&path, bytes)?)
    };
    let cfg = fx.tmp.path().join("host-b");
    crate::engine::create::make_config_dir(&cfg)?;
    let asked: Asked = Arc::new(std::sync::Mutex::new(Vec::new()));

    let mut flipped = bytes.clone();
    *flipped.get_mut(at + 40).context("short head")? ^= 1;
    write(&flipped)?;
    refused(
        recover_as(&cfg, fx.dest(1)?, Some(&added.reference), PHRASE_B, &asked).await,
        "no slot this phrase opens",
    )?;

    let forged = crate::engine::catalog_pages::slot::Slot::seal(
        &keypair(PHRASE_B)?.1,
        &[3; 32],
        &crate::utils::tag::CatalogKey::from(Zeroizing::new([4; 32])),
        &Namespace::of(&fx.catalog()?.public_key()?),
    )?;
    let mut replaced = bytes.clone();
    replaced.splice(at..at + 186, forged.0);
    write(&replaced)?;
    refused(
        recover_as(&cfg, fx.dest(1)?, Some(&added.reference), PHRASE_B, &asked).await,
        "do not match the reference",
    )?;
    assert!(!cfg.join("t.db").exists());

    write(&bytes)?;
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
    let altered = Reference::of(&Identity {
        public_key: fx.catalog()?.public_key()?,
        naming_key: Zeroizing::new([3; 32]),
        catalog_key: crate::utils::tag::CatalogKey::from(Zeroizing::new([4; 32])),
    })
    .to_string();
    let cfg = fx.tmp.path().join("host-a");
    crate::engine::create::make_config_dir(&cfg)?;
    refused(
        recover_as(&cfg, fx.dest(0)?, Some(&altered), &fx.phrase, &asked).await,
        "other keys than the reference commits to",
    )?;
    let recovered = recover_as(
        &cfg,
        fx.dest(0)?,
        Some(&added.reference),
        &fx.phrase,
        &asked,
    )
    .await?;
    assert_eq!(recovered.generation, 2);
    let (a, _) = restored(&fx, &cfg, &fx.tmp.path().join("out"), None, &fx.phrase).await?;
    assert_eq!(a, fs::read(fx.src.join("a.txt"))?);
    Ok(())
}

/// The key cache is made again with the phrase of any active recipient, and
/// holds the keys the founding phrase gave. The phrase of no recipient, and
/// that of one being added or removed, is refused with its state named, by
/// the cache as by a restore, and nothing is written.
#[tokio::test]
async fn a_recipient_phrase_unlocks_the_key_cache() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    let cached = wkey::cached_keys(&fx.cfg, "t")?;
    STOP_AT.set(Some(Stop::Begun));
    refused(fx.add(PHRASE_C, &fx.phrase), "stopped at Begun")?;
    fs::remove_file(wkey::wkey_path(&fx.cfg, "t"))?;

    let out = fx.tmp.path().join("out");
    for (phrase, told) in [
        (
            UNRELATED,
            "Incorrect mnemonic for backup \"t\". Use an active recipient's phrase",
        ),
        (PHRASE_C, "is still being added"),
    ] {
        refused(wkey::unlock(&fx.cfg, "t", given(phrase)).map(drop), told)?;
        refused(restored(&fx, &fx.cfg, &out, None, phrase).await, told)?;
    }
    assert!(!wkey::wkey_path(&fx.cfg, "t").exists());
    assert!(!out.exists());

    let unlocked = wkey::unlock(&fx.cfg, "t", given(PHRASE_B))?;
    assert_eq!(**unlocked.naming_key, **cached.naming_key);
    assert_eq!(
        unlocked.catalog_key.as_bytes(),
        cached.catalog_key.as_bytes()
    );
    assert!(wkey::wkey_path(&fx.cfg, "t").is_file());

    // The phrase of a recipient being removed: refused.
    STOP_AT.set(Some(Stop::Removing));
    refused(remove((&fx.cfg, "t"), &added.string), "stopped at Removing")?;
    fs::remove_file(wkey::wkey_path(&fx.cfg, "t"))?;
    refused(
        wkey::unlock(&fx.cfg, "t", given(PHRASE_B)).map(drop),
        "that is being removed",
    )?;
    Ok(())
}
