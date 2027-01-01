use super::output::{self, Output};
use crate::{
    cli::{
        actions::{Action, run::ask_phrase},
        globals::GlobalArgs,
    },
    db::sqlite::format1::RecipientState,
    engine::{
        edit::{EditBackupRequest, EditBackupResult, edit},
        recipients::{self, Added, AskPhrase, Listed, NOT_REVOCATION, Removed},
    },
    format1::kem::RecipientKey,
    utils::format::escaped_path,
};
use anyhow::{Result, anyhow};
use std::{cell::OnceCell, io::Write, path::Path};
use zeroize::Zeroizing;

/// Handle the edit action.
///
/// # Errors
/// Returns an error if the backup database is missing or cannot be updated.
pub fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    if let Action::Edit {
        name,
        add_directories,
        add_files,
        add_destinations,
        remove_directories,
        remove_files,
        remove_destinations,
        remove_destination_ids,
        size_limits,
        version_edits,
        retention,
        add_recipient,
        remove_recipient,
    } = action
    {
        if let Some(string) = add_recipient {
            let added = add(&globals.home, &name, &string, globals.quiet)?;
            if !globals.quiet {
                return output::finish(
                    print_added(&mut std::io::stdout().lock(), &added),
                    Ok(()),
                    "",
                );
            }
            return Ok(());
        }
        if let Some(string) = remove_recipient {
            let label = name.clone();
            let ask = Box::new(move || {
                rpassword::prompt_password(format!(
                    "Enter the founding recovery phrase of \"{label}\" to remove this recipient: "
                ))
                .map(Zeroizing::new)
                .map_err(|err| {
                    anyhow!(
                        "The founding recovery phrase could not be asked for ({err}): remove \
                         this recipient from a terminal"
                    )
                })
            });
            let removed = recipients::remove((&globals.home, &name), &string, ask)?;
            if !globals.quiet {
                return output::finish(
                    print_removed(&mut std::io::stdout().lock(), &removed),
                    Ok(()),
                    "",
                );
            }
            return Ok(());
        }
        let result = edit(EditBackupRequest {
            name: name.clone(),
            config_dir: globals.home.clone(),
            add_directories,
            add_files,
            add_destinations,
            remove_directories,
            remove_files,
            remove_destinations,
            remove_destination_ids,
            size_limits,
            version_edits,
            retention,
            ask_phrase: Some(Box::new(ask_phrase(&globals.home, &name))),
        })?;

        if !globals.quiet {
            for warning in &result.warnings {
                let _ = writeln!(std::io::stderr(), "Warning: {warning}");
            }
            for removal in &result.unmatched_removals {
                let _ = writeln!(
                    std::io::stderr(),
                    "Not in the backup, nothing removed: {removal}"
                );
            }
            let mut out = Output::stdout();
            print_config(&mut out, &name, &result);
            return out.finish(Ok(()));
        }
    }

    Ok(())
}

/// Add a recipient, asking for the phrase of an active recipient at the
/// terminal, and showing the keys wrapped (unless `quiet`).
fn add(config_dir: &Path, name: &str, string: &str, quiet: bool) -> Result<Added> {
    let label = name.to_string();
    let ask = Box::new(move || {
        rpassword::prompt_password(format!(
            "Enter the recovery phrase of an active co-owner of \"{label}\" (yours, not the \
             new recipient's): "
        ))
        .map(Zeroizing::new)
        .map_err(|err| {
            anyhow!(
                "The recovery phrase could not be asked for ({err}): add a recipient from a \
                 terminal"
            )
        })
    });
    let err = &mut std::io::stderr();
    add_asking((config_dir, name), string, quiet, err, ask)
}

/// Tell the fingerprint on `err` before the words are asked for, while the
/// grant can still be stopped.
fn add_asking(
    backup: (&Path, &str),
    string: &str,
    quiet: bool,
    err: &mut impl Write,
    ask: AskPhrase,
) -> Result<Added> {
    if !quiet && let Ok(key) = RecipientKey::from_recipient_text(string) {
        let _ = writeln!(err, "{}", fingerprint_line(&key));
    }
    let bar = OnceCell::new();
    let progress = |wrapped: u64| {
        if !quiet {
            let bar = bar.get_or_init(indicatif::ProgressBar::new_spinner);
            bar.set_position(wrapped);
            bar.set_message(format!(
                "Wrapping the session keys to the new recipient: {wrapped}"
            ));
        }
    };
    let added = recipients::add(backup, string, ask, &progress);
    if let Some(bar) = bar.into_inner() {
        bar.finish_and_clear();
    }
    added
}

fn fingerprint_line(key: &RecipientKey) -> String {
    format!(
        "Recipient fingerprint: {}. It must be the one the person reads out to you.",
        key.fingerprint()
    )
}

fn print_added(out: &mut impl Write, added: &Added) -> std::io::Result<()> {
    writeln!(out, "Recipient added: {}", added.string)?;
    writeln!(
        out,
        "A recipient is a co-owner of the backup: with their phrase and the reference below, \
         they can recover and restore it, run it, and add recipients. Removing a co-owner requires the founding words."
    )?;
    writeln!(
        out,
        "Pack objects were not changed. The recipient can recover from each destination \
         that received the new catalog."
    )?;
    for notice in &added.publication {
        writeln!(out, "{notice}")?;
    }
    writeln!(
        out,
        "They keep their own phrase. Send them only this reference:"
    )?;
    writeln!(out, "{}", added.reference)?;
    out.flush()
}

fn print_removed(out: &mut impl Write, removed: &Removed) -> std::io::Result<()> {
    writeln!(
        out,
        "Removed: {}. It is no longer given new keys.",
        removed.string
    )?;
    writeln!(out, "{NOT_REVOCATION}")?;
    for notice in &removed.publication {
        writeln!(out, "{notice}")?;
    }
    out.flush()
}

fn print_config(out: &mut Output, name: &str, result: &EditBackupResult) {
    out.line(format_args!("Backup: {name}"));
    let dirs: Vec<String> = result.directories.iter().map(|p| escaped_path(p)).collect();
    let files: Vec<String> = result.files.iter().map(|p| escaped_path(p)).collect();
    print_section(out, "Directories", &dirs);
    print_section(out, "Files", &files);
    let destinations: Vec<String> = result
        .destinations
        .iter()
        .map(|at| escaped_path(std::path::Path::new(at)))
        .collect();
    print_section(out, "Destinations", &destinations);
    let recipients: Vec<String> = result.recipients.iter().map(recipient_line).collect();
    print_section(out, "Recipients", &recipients);
    match &result.reference {
        Ok(Some(reference)) => out.line(format_args!("  Reference: {reference}")),
        Ok(None) => out.line(format_args!("  Reference: unavailable")),
        Err(reason) => out.line(format_args!("  Reference: unavailable ({reason:#})")),
    }
}

/// A recipient as `edit` lists it: its recipient string and where it is.
fn recipient_line(recipient: &Listed) -> String {
    let state = match recipient.state {
        _ if recipient.founding => "founding",
        RecipientState::Active => "active",
        RecipientState::Adding => "being added, unfinished: run the same edit again",
        RecipientState::Removing => "being removed, unfinished: run the same edit again",
    };
    format!("{} ({state})", recipient.string)
}

fn print_section(out: &mut Output, label: &str, entries: &[String]) {
    if entries.is_empty() {
        return;
    }

    out.line(format_args!("  {label}:"));

    let mut iter = entries.iter().peekable();
    while let Some(entry) = iter.next() {
        let prefix = if iter.peek().is_none() {
            "└──"
        } else {
            "├──"
        };
        out.line(format_args!("  {prefix} {entry}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cli::{commands, dispatch, exit},
        db::sqlite::SqliteCatalog,
        engine::{
            create::{CreateBackupRequest, created},
            testing::TempRoot,
        },
    };
    use std::{ffi::OsStr, fs};

    #[test]
    fn a_local_source_edit_needs_no_writer_without_a_publication() -> Result<()> {
        let root = TempRoot::new()?;
        let config = root.path().join("cfg");
        let source = root.path().join("new-source");
        crate::engine::create::make_config_dir(&config)?;
        fs::create_dir(&source)?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "demo".into(),
            config_dir: config.clone(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        })?;
        let writer = config.join("demo.writer");
        fs::write(&writer, b"damaged writer\n")?;

        let matches = commands::new(config.clone()).try_get_matches_from([
            OsStr::new("backup"),
            OsStr::new("edit"),
            OsStr::new("demo"),
            OsStr::new("-d"),
            source.as_os_str(),
        ])?;
        let result = handle(
            dispatch::handler(&matches)?,
            &GlobalArgs::new(&config, false),
        );

        let catalog = SqliteCatalog::open_to_read(&config.join("demo.db"))?;
        assert_eq!(catalog.configured_directories()?, [source]);
        assert_eq!(fs::read(writer)?, b"damaged writer\n");
        let status = result.as_ref().err().map_or(0, exit::status);
        assert_eq!(status, 0, "{result:?}");
        Ok(())
    }

    /// What was written so far, readable while it is written to.
    #[derive(Clone, Default)]
    struct Shown(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl Shown {
        fn text(&self) -> Result<String> {
            Ok(String::from_utf8(self.0.borrow().clone())?)
        }
    }

    impl Write for Shown {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The fingerprint of the line is shown before the words are asked for,
    /// as `backup recipient` shows it to the person; not with `-q`.
    #[test]
    fn an_added_recipient_is_shown_by_fingerprint_before_the_words() -> Result<()> {
        use crate::format1::{tree::Root, words::Words};

        let root = TempRoot::new()?;
        let config = root.path().join("cfg");
        crate::engine::create::make_config_dir(&config)?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "demo".into(),
            config_dir: config.clone(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        })?;
        let key = Root::from_words(Words::generate()?)?.recipient_key()?;
        let line = key.to_recipient_text()?;
        for quiet in [false, true] {
            let mut shown = Shown::default();
            let at_question = shown.clone();
            let ask = Box::new(move || Err(anyhow!("asked after [{}]", at_question.text()?)));
            let stopped = add_asking((&config, "demo"), &line, quiet, &mut shown, ask)
                .err()
                .ok_or_else(|| anyhow!("added without the words"))?;
            let expected = if quiet {
                String::new()
            } else {
                format!(
                    "Recipient fingerprint: {}. It must be the one the person reads out to you.\n",
                    key.fingerprint()
                )
            };
            let told = format!("{stopped:#}");
            assert!(
                told.contains(&format!("asked after [{expected}]")),
                "{told}"
            );
            assert_eq!(shown.text()?, expected);
        }
        Ok(())
    }

    fn listed(state: RecipientState, founding: bool) -> Listed {
        Listed {
            string: "backup-recipient-00".to_string(),
            state,
            founding,
        }
    }

    /// Each state is told, and the founding recipient as such.
    #[test]
    fn a_recipient_is_listed_with_its_state() {
        assert_eq!(
            recipient_line(&listed(RecipientState::Active, true)),
            "backup-recipient-00 (founding)"
        );
        assert_eq!(
            recipient_line(&listed(RecipientState::Active, false)),
            "backup-recipient-00 (active)"
        );
        assert!(recipient_line(&listed(RecipientState::Adding, false)).contains("being added"));
        assert!(recipient_line(&listed(RecipientState::Removing, false)).contains("being removed"));
    }

    /// A removal says it is not revocation, in the design's words, and never
    /// calls itself a revocation.
    #[test]
    fn a_removal_says_it_is_not_revocation() -> Result<()> {
        let mut out = Vec::new();
        print_removed(
            &mut out,
            &Removed {
                string: "backup-recipient-00".to_string(),
                publication: vec!["Destination 1: published generation 2".to_owned()],
            },
        )?;
        let out = String::from_utf8(out)?;
        assert!(out.contains("no longer given new keys"), "{out}");
        assert!(out.contains("Removing is not revocation"), "{out}");
        assert!(
            out.contains("Destination 1: published generation 2"),
            "{out}"
        );
        assert!(
            out.contains("new phrase for a separate backup with different keys"),
            "{out}"
        );
        assert!(!out.contains("revoked"), "{out}");
        Ok(())
    }

    /// An add tells the reference, what is published again, and that the
    /// recipient is a co-owner, never a reader.
    #[test]
    fn an_add_tells_the_reference_and_the_publication_owed() -> Result<()> {
        let mut out = Vec::new();
        print_added(
            &mut out,
            &Added {
                string: "backup-recipient-00".to_string(),
                reference: "backup-ref-11".to_string(),
                resumed: false,
                wrapped: 3,
                publication: vec!["Destination 1: published generation 2".to_owned()],
            },
        )?;
        let out = String::from_utf8(out)?;
        assert!(out.lines().any(|line| line == "backup-ref-11"), "{out}");
        assert!(
            out.contains("Destination 1: published generation 2"),
            "{out}"
        );
        assert!(out.contains("Send them only this reference"), "{out}");
        assert!(out.contains("co-owner"), "{out}");
        assert!(!out.contains("read-only"), "{out}");
        Ok(())
    }
}
