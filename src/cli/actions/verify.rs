use crate::{
    cli::{
        actions::{Action, lock_backup, run::resolve_keys},
        globals::GlobalArgs,
    },
    engine::verify::{Depth, Sample, VerifyReport, verify_to},
};
use anyhow::{Result, anyhow};

/// How many troubles are spelled out; the rest is counted.
const TROUBLES_SHOWN: usize = 20;

/// Handle the verify action.
///
/// # Errors
/// Returns an error if the backup is missing, if the catalog cannot be read or
/// written, if a blob copy could not be looked at, read or written, and if the
/// backup is not whole when the command is done: a check that found a copy
/// missing or damaged, a repair that could not recover a content.
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    if let Action::Verify {
        name,
        repair,
        temp_dir,
        deep,
        wait,
    } = action
    {
        // A repair writes, so it takes the backup's lock, before anything else: one
        // that finds another command at work says so and changes nothing. A check
        // only reads and needs no lock.
        let lock = if repair {
            Some(lock_backup(globals, &name, wait).await?)
        } else {
            None
        };

        // Re-sealing missing-everywhere blobs reads the source files and needs the
        // naming key to confirm they still match; resolving it may prompt for the
        // mnemonic. An existence-only check needs no secret.
        let keys = if repair {
            Some(resolve_keys(&globals.home, &name)?)
        } else {
            None
        };

        // Comparing the bytes of a copy with the catalog needs no secret either:
        // the hash on record is that of the sealed blob.
        let depth = if deep { Depth::Bytes } else { Depth::Size };
        let report =
            verify_to(&globals.home, &name, lock, keys, depth, temp_dir.as_deref()).await?;

        if !globals.quiet {
            print_report(&name, repair, deep, &report);
        }
        // What could not be checked or repaired makes the command fail, after
        // the report of what was; and so does a backup that is not whole, which
        // is what a check is run to find out, also when nothing is printed.
        if let Some(failure) = failure(&name, repair, deep, &report) {
            return Err(anyhow!(failure));
        }
    }

    Ok(())
}

/// Why the command has failed, if it has: what could not be checked or
/// repaired, and what the backup lacks now that the command is done.
fn failure(name: &str, repair: bool, deep: bool, report: &VerifyReport) -> Option<String> {
    let parts: Vec<String> = [
        trouble_summary(&report.troubles, repair),
        lack_summary(name, repair, deep, report),
    ]
    .into_iter()
    .flatten()
    .collect();

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

/// What the backup lacks when the command is done, if anything.
///
/// A check changes nothing, so every copy it found missing still is, and a
/// record of a copy that is gone still stands (the next run would go by it). A
/// repair has dealt with both, except for the content it could not recover.
fn lack_summary(name: &str, repair: bool, deep: bool, report: &VerifyReport) -> Option<String> {
    if let Some(packs) = &report.pack_copies {
        let mut lacks = Vec::new();
        if !repair && packs.missing > 0 {
            lacks.push(format!(
                "{} recorded pack copy(ies) are gone or damaged.{}",
                packs.missing,
                damaged_note(report)
            ));
        }
        if report.missing > 0 {
            lacks.push(format!(
                "{} owed chunk copy(ies) are missing.",
                report.missing
            ));
        }
        if !report.lost_catalogs.is_empty() {
            lacks.push(format!(
                "What was backed up last cannot be recovered from {} destination(s) alone.",
                report.lost_catalogs.len()
            ));
        }
        return (!lacks.is_empty()).then(|| lacks.join("\n"));
    }

    if repair {
        let mut lacks = Vec::new();
        if !report.unrecoverable.is_empty() {
            lacks.push(format!(
                "{} content object(s) could not be recovered: they are gone from every \
                 destination and the source files are missing or changed.",
                report.unrecoverable.len()
            ));
        }
        if !report.lost_catalogs.is_empty() {
            lacks.push(format!(
                "The catalog could not be published again at {} destination(s).",
                report.lost_catalogs.len()
            ));
        }
        return (!lacks.is_empty()).then(|| lacks.join("\n"));
    }

    let mut lacks = Vec::new();
    if report.missing > 0 {
        lacks.push(format!("{} blob copy(ies) are missing", report.missing));
    }
    if !report.lost_catalogs.is_empty() {
        lacks.push(format!(
            "what was backed up last cannot be recovered from {} destination(s) alone",
            report.lost_catalogs.len()
        ));
    }
    if report.unused_missing > 0 {
        lacks.push(format!(
            "{} copy(ies) on record of content that no version uses are gone",
            report.unused_missing
        ));
    }
    if lacks.is_empty() {
        return None;
    }
    Some(format!(
        "{}.{} Run `{}`.",
        lacks.join(", and "),
        damaged_note(report),
        repair_command(name, deep)
    ))
}

/// The repair that puts right what a check found. What a deep check found is
/// found again only by a repair that reads the copies too: one that goes by
/// their size would take a copy with other bytes for the blob.
fn repair_command(name: &str, deep: bool) -> String {
    format!(
        "backup verify {name} --repair{}",
        if deep { " --deep" } else { "" }
    )
}

/// How many of the copies that are not held are in place and are not the blob
/// on record, as a sentence; nothing when none is.
fn damaged_note(report: &VerifyReport) -> String {
    if report.damaged == 0 {
        return String::new();
    }

    format!(
        " {} of them are in place and damaged (not the bytes that were stored).",
        report.damaged
    )
}

/// The troubles of a check or a repair as one message, if there are any.
fn trouble_summary(troubles: &Sample, repair: bool) -> Option<String> {
    if troubles.is_empty() {
        return None;
    }
    let mut summary = format!(
        "{} thing(s) at the destinations could not be {}:",
        troubles.len(),
        if repair {
            "checked, repaired or published"
        } else {
            "checked"
        }
    );
    for trouble in troubles.iter().take(TROUBLES_SHOWN) {
        summary.push_str("\n  ");
        summary.push_str(trouble);
    }
    let more = troubles.len().saturating_sub(TROUBLES_SHOWN);
    if more > 0 {
        summary.push_str("\n  (and ");
        summary.push_str(&more.to_string());
        summary.push_str(" more)");
    }
    // A check only reads; a repair has recorded what it found gone.
    summary.push_str(if repair {
        "\nA copy that was found gone or damaged is recorded as such; the copies that could not \
         be looked at or read are on record as they were. Run the command again once the destinations \
         can be read and written."
    } else {
        "\nNothing was recorded: a check only reads. Run it again once the destinations can be \
         read."
    });

    Some(summary)
}

/// The destinations where the published catalog that seals the versions is
/// gone, damaged or out of date, and what a repair did about it.
fn print_lost_catalogs(name: &str, repair: bool, deep: bool, report: &VerifyReport) {
    if !report.republished.is_empty() {
        println!(
            "The published catalog was gone or damaged at {} destination(s); it was published \
             there again:",
            report.republished.len()
        );
        for republished in &report.republished {
            println!("  {republished}");
        }
    }
    if report.lost_catalogs.is_empty() {
        return;
    }
    if repair {
        println!(
            "The published catalog is gone or damaged at {} destination(s), and could not be \
             published there again:",
            report.lost_catalogs.len()
        );
    } else if report.pack_copies.is_some() {
        println!(
            "What was backed up last cannot be recovered from {} destination(s) alone.",
            report.lost_catalogs.len()
        );
    } else {
        println!(
            "What was backed up last cannot be recovered from {} destination(s) alone: the \
             catalog published there is gone, damaged or older. Run `{}` to publish it:",
            report.lost_catalogs.len(),
            repair_command(name, deep)
        );
    }
    for lost in &report.lost_catalogs {
        println!("  {lost}");
    }
}

fn print_packs(
    name: &str,
    repair: bool,
    deep: bool,
    report: &VerifyReport,
    packs: &crate::engine::verify::PackCopiesChecked,
) {
    println!(
        "Checked {} recorded pack copy(ies) across {} destination(s) for \"{name}\".",
        packs.checked, report.destinations
    );
    if packs.missing > 0 {
        println!(
            "Gone or damaged pack copies: {}.{}",
            packs.missing,
            damaged_note(report)
        );
    }
    if repair {
        if report.repaired_by_copy > 0 {
            println!(
                "Counted {} pack copy(ies) from existing packs, including {} copy(ies) from packs found without a record.",
                report.repaired_by_copy, report.from_unrecorded
            );
        }
        if report.repaired_by_reseal > 0 {
            println!(
                "Counted {} pack copy(ies) resealed from source files.",
                report.repaired_by_reseal
            );
        }
    } else if packs.missing > 0 || report.missing > 0 {
        println!(
            "Run `{}` to repair the destination(s).",
            repair_command(name, deep)
        );
    }
    if report.missing > 0 {
        println!("Missing owed chunk copies: {}.", report.missing);
    }
    if !report.unrecoverable.is_empty() {
        println!(
            "Content objects with chunks still missing after repair: {}.",
            report.unrecoverable.len()
        );
        print_unrecoverable_ids(report);
    }
    print_lost_catalogs(name, repair, deep, report);
}

fn print_report(name: &str, repair: bool, deep: bool, report: &VerifyReport) {
    if let Some(packs) = &report.pack_copies {
        print_packs(name, repair, deep, report, packs);
        return;
    }

    println!(
        "Verified {} content object(s) across {} destination(s) for \"{name}\".",
        report.content_ids, report.destinations
    );

    if report.unused_missing > 0 {
        // Not missing from any version: only the record of it was wrong.
        if repair {
            println!(
                "Dropped the record of {} missing copy(ies) of content that no version uses.",
                report.unused_missing
            );
        } else {
            println!(
                "Missing copies of content that no version uses: {}. Run `{}` to drop their \
                 records.",
                report.unused_missing,
                repair_command(name, deep)
            );
        }
    }
    if report.damaged > 0 {
        println!(
            "Damaged copies (in place, and not the bytes that were stored): {}. They count as \
             missing.",
            report.damaged
        );
    }
    print_lost_catalogs(name, repair, deep, report);
    if report.missing == 0 {
        if report.troubles.is_empty()
            && report.unused_missing == 0
            && report.lost_catalogs.is_empty()
            && report.republished.is_empty()
        {
            if deep {
                println!("All blobs present, with the bytes that were stored. Nothing to repair.");
            } else {
                println!("All blobs present. Nothing to repair.");
            }
        }
        return;
    }

    println!("Missing blob copies: {}.", report.missing);

    if !repair {
        println!("Run `{}` to restore them.", repair_command(name, deep));
        return;
    }

    if report.from_unrecorded > 0 {
        println!(
            "Found {} object(s) in a copy that was in place without a record (no recorded copy \
             could be used).",
            report.from_unrecorded
        );
    }
    if report.repaired_by_copy > 0 {
        println!(
            "Repaired {} copy(ies) from a healthy destination.",
            report.repaired_by_copy
        );
    }
    if report.repaired_by_reseal > 0 {
        println!(
            "Re-sealed {} object(s) from source files.",
            report.repaired_by_reseal
        );
    }
    if report.unrecoverable.is_empty() {
        if report.troubles.is_empty() {
            println!("All missing blobs repaired.");
        }
    } else {
        println!(
            "{} object(s) could NOT be recovered (gone from every destination and the \
             source files are missing or changed):",
            report.unrecoverable.len()
        );
        print_unrecoverable_ids(report);
    }
}

fn print_unrecoverable_ids(report: &VerifyReport) {
    for id in &report.unrecoverable {
        println!("  {id}");
    }
    if report.unrecoverable.more() > 0 {
        println!("  (and {} more)", report.unrecoverable.more());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cli::{actions::run, exit},
        engine::{
            create::{CreateBackupRequest, created as create},
            lock::CatalogLock,
            testing::TempRoot,
            wkey,
        },
    };
    use anyhow::anyhow;
    use std::fs;

    /// Troubles are listed, up to a point, and make the command fail.
    #[test]
    fn troubles_are_listed_and_counted() -> Result<()> {
        assert_eq!(trouble_summary(&Sample::default(), true), None);

        let two = Sample::from(vec![
            "cannot store b at /y".to_string(),
            "cannot read a at /x".to_string(),
        ]);
        let summary = trouble_summary(&two, true).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.starts_with(
            "2 thing(s) at the destinations could not be checked, repaired or published:"
        ));
        assert!(summary.contains("\n  cannot read a at /x\n  cannot store b at /y\n"));
        assert!(summary.contains("found gone or damaged is recorded"));
        assert!(!summary.contains("more)"));

        // A check changes nothing, and does not say that it did.
        let summary = trouble_summary(&two, false).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.starts_with("2 thing(s) at the destinations could not be checked:"));
        assert!(summary.contains("Nothing was recorded"));
        assert!(!summary.contains("is recorded as such"));

        let many: Sample = (0..TROUBLES_SHOWN + 3)
            .rev()
            .map(|n| format!("trouble {n:02}"))
            .collect::<Vec<_>>()
            .into();
        let summary = trouble_summary(&many, true).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.contains("trouble 19\n  (and 3 more)"));
        assert!(!summary.contains("trouble 20"));

        Ok(())
    }

    fn report() -> VerifyReport {
        VerifyReport {
            destinations: 2,
            content_ids: 5,
            pack_copies: None,
            missing: 0,
            unused_missing: 0,
            damaged: 0,
            from_unrecorded: 0,
            repaired_by_copy: 0,
            repaired_by_reseal: 0,
            unrecoverable: Sample::default(),
            lost_catalogs: Vec::new(),
            republished: Vec::new(),
            troubles: Sample::default(),
        }
    }

    #[test]
    fn pack_repair_fails_for_chunks_still_owed() {
        let repaired = VerifyReport {
            pack_copies: Some(crate::engine::verify::PackCopiesChecked {
                checked: 2,
                missing: 1,
            }),
            damaged: 1,
            repaired_by_copy: 1,
            ..report()
        };
        assert!(failure("t", false, true, &repaired).is_some());
        assert_eq!(failure("t", true, true, &repaired), None);
        let incomplete = VerifyReport {
            missing: 1,
            ..repaired
        };
        assert_eq!(
            failure("t", true, true, &incomplete).as_deref(),
            Some("1 owed chunk copy(ies) are missing.")
        );
    }

    /// A check fails when it found something missing, since it has left it so;
    /// a repair fails only for what it could not put right.
    #[test]
    fn a_backup_that_is_not_whole_makes_the_command_fail() -> Result<()> {
        for repair in [false, true] {
            assert_eq!(failure("t", repair, false, &report()), None);
        }

        let lacking = VerifyReport {
            missing: 3,
            ..report()
        };
        let said = failure("t", false, false, &lacking).ok_or_else(|| anyhow!("a check passed"))?;
        assert_eq!(
            said,
            "3 blob copy(ies) are missing. Run `backup verify t --repair`."
        );
        // A repair that got them all back has nothing left to say.
        let repaired = VerifyReport {
            repaired_by_copy: 2,
            repaired_by_reseal: 1,
            ..lacking
        };
        assert_eq!(failure("t", true, false, &repaired), None);

        let stale = VerifyReport {
            unused_missing: 1,
            ..report()
        };
        let said = failure("t", false, false, &stale).ok_or_else(|| anyhow!("a check passed"))?;
        assert!(said.starts_with("1 copy(ies) on record of content that no version uses"));
        // A repair has dropped the record.
        assert_eq!(failure("t", true, false, &stale), None);

        // A copy that is in place and is not the blob is missing, and said to
        // be there.
        let damaged = VerifyReport {
            missing: 2,
            damaged: 1,
            ..report()
        };
        let said = failure("t", false, false, &damaged).ok_or_else(|| anyhow!("a check passed"))?;
        assert_eq!(
            said,
            "2 blob copy(ies) are missing. 1 of them are in place and damaged (not the bytes \
             that were stored). Run `backup verify t --repair`."
        );
        assert_eq!(failure("t", true, false, &damaged), None);
        // What was found by reading the copies is repaired by reading them.
        let said = failure("t", false, true, &damaged).ok_or_else(|| anyhow!("a check passed"))?;
        assert!(
            said.ends_with("Run `backup verify t --repair --deep`."),
            "{said}"
        );

        let lost = VerifyReport {
            missing: 2,
            unrecoverable: vec!["aa".to_string(), "bb".to_string()].into(),
            ..report()
        };
        let said = failure("t", true, false, &lost).ok_or_else(|| anyhow!("a repair passed"))?;
        assert!(said.starts_with("2 content object(s) could not be recovered"));

        // What could not be checked comes first, and what is missing is still said.
        let both = VerifyReport {
            missing: 1,
            troubles: vec!["cannot read a at /x".to_string()].into(),
            ..report()
        };
        let said = failure("t", false, false, &both).ok_or_else(|| anyhow!("a check passed"))?;
        assert!(said.starts_with("1 thing(s) at the destinations could not be checked:"));
        assert!(said.ends_with("\n1 blob copy(ies) are missing. Run `backup verify t --repair`."));
        Ok(())
    }

    /// A check of a backup that lost a blob fails, also when it prints nothing;
    /// the repair that gets it back succeeds, and so does the check after it.
    #[tokio::test]
    async fn a_check_fails_until_the_backup_is_whole_again() -> Result<()> {
        // A source is a canonical path, which the temporary directory may not be.
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        let dests = [tmp.path().join("one"), tmp.path().join("two")];
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"kept in two places")?;
        create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: dests
                .iter()
                .map(|dest| dest.to_string_lossy().into_owned())
                .collect(),
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        let run = Action::Run {
            name: "t".to_string(),
            gitignore: false,
            no_ignore: false,
            dry_run: false,
            rehash: false,
            ignore_inode: false,
            ignore_ctime: false,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            wait: false,
        };
        run::handle(run, globals.clone()).await?;
        handle(verify_action(false), &globals).await?;

        // What the backup has at the second destination is gone; the
        // destination is still there.
        let [_, second] = &dests;
        // Its disk lost every blob of the backup (the directories of their
        // shards), and kept the catalog that was published there.
        let namespace = crate::engine::testing::namespace_dir(second)?;
        for entry in fs::read_dir(&namespace)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && entry.file_name().len() == 2 {
                fs::remove_dir_all(entry.path())?;
            }
        }
        let Err(err) = handle(verify_action(false), &globals).await else {
            return Err(anyhow!("a check passed over a missing blob"));
        };
        assert_eq!(exit::status(&err), 1, "{err:#}");
        assert!(
            format!("{err:#}").contains("1 blob copy(ies) are missing"),
            "{err:#}"
        );

        handle(verify_action(true), &globals).await?;
        handle(verify_action(false), &globals).await
    }

    /// Two backups at one destination keep apart: each runs, publishes its
    /// catalog in its own namespace, and checks whole; a repair of one
    /// touches nothing of the other.
    #[tokio::test]
    async fn two_backups_share_a_destination() -> Result<()> {
        let tmp = TempRoot::new()?;
        let (cfg, dest) = (tmp.path().join("cfg"), tmp.path().join("dest"));
        fs::create_dir_all(&cfg)?;
        let globals = GlobalArgs::new(&cfg, true);
        let mut namespaces = Vec::new();
        for name in ["t", "u"] {
            let src = tmp.path().join(format!("src-{name}"));
            fs::create_dir_all(&src)?;
            fs::write(src.join("a.txt"), format!("only in {name}"))?;
            create(CreateBackupRequest {
                name: name.to_string(),
                config_dir: cfg.clone(),
                directories: vec![src],
                files: Vec::new(),
                destinations: vec![dest.to_string_lossy().into_owned()],
            })?;
            let run = Action::Run {
                name: name.to_string(),
                gitignore: false,
                no_ignore: false,
                dry_run: false,
                rehash: false,
                ignore_inode: false,
                ignore_ctime: false,
                accept_unmounted: Vec::new(),
                temp_dir: None,
                wait: false,
            };
            run::handle(run, globals.clone()).await?;
        }
        for entry in fs::read_dir(&dest)? {
            let path = entry?.path();
            if path.is_dir() {
                namespaces.push(path);
            }
        }
        assert_eq!(namespaces.len(), 2, "{namespaces:?}");
        for namespace in &namespaces {
            assert!(namespace.join("heads").join("1").is_file());
            assert!(namespace.join("catalog").join("1").is_file());
        }
        let check = |name: &str, repair| Action::Verify {
            name: name.to_string(),
            repair,
            temp_dir: None,
            deep: true,
            wait: false,
        };
        for name in ["t", "u"] {
            handle(check(name, false), &globals).await?;
        }
        // A repair of one with nothing to do leaves the other as it was.
        let before = crate::engine::testing::tree(&dest)?;
        handle(check("t", true), &globals).await?;
        assert_eq!(crate::engine::testing::tree(&dest)?, before);
        handle(check("u", false), &globals).await
    }

    fn verify_action(repair: bool) -> Action {
        Action::Verify {
            name: "t".to_string(),
            repair,
            temp_dir: None,
            deep: false,
            wait: false,
        }
    }

    /// A repair fails while another command holds the lock, with the status for
    /// "already running" and before the mnemonic is asked for; a check does not
    /// need the lock.
    #[tokio::test]
    async fn a_repair_fails_while_the_backup_is_locked() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cfg = tmp.path().join("cfg");
        let dest = tmp.path().join("dest");
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&dest)?;
        create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        // Without the key cache a repair has to ask for the mnemonic, which fails
        // here: the test has no terminal. A repair that is refused never gets there.
        fs::remove_file(wkey::wkey_path(&cfg, "t"))?;

        let _held = CatalogLock::try_acquire(&cfg, "t")?;

        let Err(err) = handle(verify_action(true), &globals).await else {
            return Err(anyhow!("a repair started although the backup is locked"));
        };
        assert_eq!(exit::status(&err), exit::BUSY, "{err:#}");

        handle(verify_action(false), &globals).await?;

        Ok(())
    }
}
