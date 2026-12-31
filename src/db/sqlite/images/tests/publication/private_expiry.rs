use super::*;

const OLD: &str = "/private small-table text in an unused piece slot";
const REMOVED_AT: i64 = 2;
const DEADLINE: i64 = REMOVED_AT + 30 * DAY;

#[derive(Clone, Copy)]
enum Change {
    Label,
    Source,
}

impl Change {
    fn first(self, p: &Publisher) -> Result<CheckedPublication> {
        let version = p.f.version()?;
        match self {
            Self::Label => p.f.db.execute(
                "UPDATE Versions SET label=? WHERE version_id=?",
                params![OLD, version],
            )?,
            Self::Source => p.f.db.execute(
                "INSERT INTO Sources(kind,path,explicit,profile) VALUES ('dir',?,1,1)",
                [OLD.as_bytes()],
            )?,
        };
        Ok(p.publish(&p.request(1, None)?)?.1)
    }

    fn remove(self, p: &Publisher) -> Result<()> {
        let sql = match self {
            Self::Label => "UPDATE Versions SET label='replacement'",
            Self::Source => "DELETE FROM Sources",
        };
        assert_eq!(p.f.db.execute(sql, [])?, 1);
        Ok(())
    }

    fn slot(self) -> [Option<i64>; 2] {
        match self {
            Self::Label => [Some(REMOVED_AT), None],
            Self::Source => [None, Some(REMOVED_AT)],
        }
    }
}

fn clocks(p: &Publisher) -> Result<[Option<i64>; 2]> {
    Ok(p.f.db.query_one(
        "SELECT names_private_expired_at,content_private_expired_at FROM ImageMark",
        [],
        |r| Ok([r.get(0)?, r.get(1)?]),
    )?)
}

fn contains_old(bytes: &[u8]) -> bool {
    bytes
        .windows(OLD.len())
        .any(|window| window == OLD.as_bytes())
}

fn inherits_old(
    p: &Publisher,
    next: &CheckedPublication,
    prior: &[&CheckedPublication],
) -> Result<bool> {
    let carries = |publication: &CheckedPublication, piece: &PieceRecord| {
        publication
            .pieces()
            .any(|object| &object.digest().hash == piece.hash().as_bytes())
    };
    let mut found = false;
    for piece in next
        .maps()
        .names()
        .pieces()
        .iter()
        .chain(next.maps().content().pieces())
    {
        if !carries(next, piece) {
            let sealed = prior
                .iter()
                .find(|old| carries(old, piece))
                .context("Missing inherited piece ciphertext")?;
            found |= contains_old(&piece_plain(sealed, piece, p)?);
        }
    }
    Ok(found)
}

fn assert_resealed(
    p: &Publisher,
    pair: &BuiltPair,
    next: &CheckedPublication,
    prior: &[&CheckedPublication],
) -> Result<()> {
    assert!(
        !inherits_old(p, next, prior)?,
        "Old private text remains in an inherited piece"
    );
    assert!(pair.names.rebuilt && pair.content.rebuilt);
    assert_eq!(
        next.pieces().count(),
        next.maps().names().pieces().len() + next.maps().content().pieces().len()
    );
    let old = prior.first().context("Missing prior publication")?;
    assert_ne!(
        next.baseline().export()?.data().rebuild_id,
        old.baseline().export()?.data().rebuild_id
    );
    assert_eq!(clocks(p)?, [None; 2]);
    Ok(())
}

fn ages_out(change: Change) -> Result<()> {
    let p = Publisher::new()?;
    let first = change.first(&p)?;
    change.remove(&p)?;
    let (pair, changed) = p.publish(&p.request(2, Some(first.baseline()))?)?;
    assert!(!pair.names.rebuilt && !pair.content.rebuilt);
    for image in [&pair.names, &pair.content] {
        assert!(!contains_old(&fs::read(&image.path)?));
    }

    let mut request = p.request(3, Some(changed.baseline()))?;
    request.now = DEADLINE - 1;
    let (pair, before) = p.publish(&request)?;
    assert!(!pair.names.rebuilt && !pair.content.rebuilt);
    assert!(
        inherits_old(&p, &before, &[&first, &changed])?,
        "Fixture must inherit the old private text"
    );
    let clock_before = clocks(&p)?;

    let mut request = p.request(4, Some(before.baseline()))?;
    request.now = DEADLINE;
    let (pair, after) = p.publish(&request)?;
    assert_resealed(&p, &pair, &after, &[&first, &changed, &before])?;
    assert_eq!(clock_before, change.slot());

    request.generation = Generation::new(5)?;
    request.now = DEADLINE + 1;
    let (pair, later) = p.publish(&request)?;
    assert!(!pair.names.rebuilt && !pair.content.rebuilt);
    assert!(!inherits_old(&p, &later, &[&first, &changed, &before])?);
    Ok(())
}

#[test]
fn changed_label_ages_out_of_inherited_pieces() -> Result<()> {
    ages_out(Change::Label)
}

#[test]
fn removed_source_ages_out_of_inherited_pieces() -> Result<()> {
    ages_out(Change::Source)
}

#[test]
fn sixty_daily_appends_without_private_removals_keep_the_pair() -> Result<()> {
    let p = Publisher::new()?;
    let mut previous = Change::Label.first(&p)?;
    for day in 1..=60 {
        let version = p.f.version()?;
        p.f.db.execute(
            "UPDATE Versions SET files_read=files_read+1, as_of=? WHERE version_id=1",
            [day * DAY],
        )?;
        p.f.db.execute(
            "UPDATE Versions SET label=? WHERE version_id=?",
            params![format!("added {day}"), version],
        )?;
        if day == 1 {
            p.f.version()?;
        } else if day == 2 {
            p.f.db.execute(
                "UPDATE Versions SET label='filled in later' WHERE version_id=3",
                [],
            )?;
        }
        let mut request = p.request(day + 1, Some(previous.baseline()))?;
        request.now = day * DAY;
        let (pair, next) = p.publish(&request)?;
        assert!(!pair.names.rebuilt && !pair.content.rebuilt, "Day {day}");
        previous = next;
    }
    assert_eq!(clocks(&p)?, [None; 2]);
    Ok(())
}

#[test]
fn lost_or_damaged_private_expiry_rebuilds_early() -> Result<()> {
    for damage in [
        "DELETE FROM ImageMark",
        "UPDATE ImageMark SET content_private_expired_at=NULL",
    ] {
        let p = Publisher::new()?;
        let first = Change::Source.first(&p)?;
        Change::Source.remove(&p)?;
        let (_, changed) = p.publish(&p.request(2, Some(first.baseline()))?)?;
        assert!(inherits_old(&p, &changed, &[&first])?);
        p.f.db.execute_batch(damage)?;
        let (pair, recovered) = p.publish(&p.request(3, Some(changed.baseline()))?)?;
        assert_resealed(&p, &pair, &recovered, &[&first, &changed])?;
    }
    Ok(())
}

#[test]
fn private_expiry_survives_a_crash_around_the_checked_mark() -> Result<()> {
    for committed in [false, true] {
        let root = tempfile::tempdir()?;
        let mut dir = temp_config_in(root.path())?;
        dir.disable_cleanup(true);
        let p = Publisher::with_fixture(Fixture::at(dir)?)?;
        let first = Change::Label.first(&p)?;
        Change::Label.remove(&p)?;
        let path = p.f.dir.path().to_path_buf();
        drop(p);

        let status = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "db::sqlite::images::tests::publication::private_expiry::crash_child",
                "--ignored",
            ])
            .env("BACKUP_PRIVATE_EXPIRY_CRASH_DIR", &path)
            .env(
                "BACKUP_PRIVATE_EXPIRY_CRASH_COMMITTED",
                committed.to_string(),
            )
            .status()?;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        let p = Publisher::with_fixture(reopen(&path)?)?;
        assert_eq!(p.f.current()?, committed);
        let mut request = p.request(3, Some(first.baseline()))?;
        request.now = if committed { DEADLINE } else { REMOVED_AT + 1 };
        let (pair, recovered) = p.publish(&request)?;
        assert_resealed(&p, &pair, &recovered, &[&first])?;
    }
    Ok(())
}

#[test]
#[ignore = "child process for the private expiry crash test"]
fn crash_child() -> Result<()> {
    let path =
        std::env::var_os("BACKUP_PRIVATE_EXPIRY_CRASH_DIR").context("Missing crash directory")?;
    let committed = std::env::var("BACKUP_PRIVATE_EXPIRY_CRASH_COMMITTED")?.parse::<bool>()?;
    let point = if committed {
        Boundary::Current
    } else {
        Boundary::BeforeCurrent
    };
    let p = Publisher::with_fixture(reopen(Path::new(&path))?)?;
    p.f.catalog.build_images_with(
        &p.f.files,
        &p.meta(),
        &p.f.rows,
        REMOVED_AT,
        false,
        &mut |boundary, _, _| {
            if boundary == point {
                rustix::process::kill_process(
                    rustix::process::getpid(),
                    rustix::process::Signal::KILL,
                )?;
            }
            Ok(())
        },
    )?;
    unreachable!("crash point was not reached");
}
