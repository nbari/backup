use crate::{
    cli::{
        actions::{
            Action,
            progress::{Display, without_line},
        },
        globals::GlobalArgs,
    },
    engine::recover::{
        AfterAnswer, Contradicted, InstallFailed, ReadBackup, ReadFrom, Recovered, Recovery,
        Trusted, Witness, Witnessed,
    },
    storage::DestinationKind,
    utils::format::escaped_path,
};
use anyhow::{Context as _, Result, anyhow};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use zeroize::Zeroizing;

/// Handle the recover action.
///
/// # Errors
/// Returns an error if the backup cannot be recovered: see
/// [`Recovery::begin`] and [`Recovery::recover`].
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    // There is nothing to draw until assembly starts, after the phrase prompt.
    let progress = Display::start(&action, globals.quiet);
    let Action::Recover {
        name,
        from,
        selection,
        reference,
    } = action
    else {
        return Ok(());
    };
    // The name is checked, and held, before the phrase is asked for.
    let recovery = Recovery::begin(&globals.home, &name)?;
    let recovery =
        recovery.with_progress(progress.as_ref().map(|display| display.counts().clone()));
    let (asked, shown, quiet) = (name.clone(), name.clone(), globals.quiet);
    let confirm = |trusted: &Trusted| without_line(|| confirm_shown(&shown, quiet)(trusted));
    let recovered = match &reference {
        Some(reference) => {
            recovery
                .recover_recipient(&from, reference, selection, ask(&asked, true), confirm)
                .await
        }
        None => {
            recovery
                .recover(&from, selection, ask(&asked, false), confirm)
                .await
        }
    };
    drop(progress);
    let recovered =
        recovered.inspect_err(|err| told_before_refusal(&mut std::io::stderr().lock(), err))?;
    // Found only in the look after the answer: told also to a quiet command.
    warn_damaged(
        &mut std::io::stderr().lock(),
        &recovered.damaged,
        recovered.generation,
    );
    if !globals.quiet {
        // Told once the backup is recovered; it is recovered all the same.
        let _ = report(&mut std::io::stdout().lock(), &name, &recovered);
        if let Some(exposed) = crate::engine::create::exposed_catalog(&globals.home, &name) {
            eprintln!("{exposed}");
        }
    }
    Ok(())
}

pub(super) async fn read_from(
    from: &ReadFrom,
    globals: &GlobalArgs,
    name: &str,
    temp_dir: Option<&Path>,
    progress: Option<&crate::engine::progress::Progress>,
) -> Result<ReadBackup> {
    if !globals.quiet
        && globals
            .home
            .join(format!("{name}.db"))
            .symlink_metadata()
            .is_ok()
    {
        let _ = writeln!(
            io::stderr(),
            "Using the published catalog for \"{name}\". The local catalog is left alone."
        );
    }
    let read = from
        .read(
            &globals.home,
            temp_dir,
            progress,
            ask(name, from.reference.is_some()),
            async |trusted| {
                let terminal = without_line(|| {
                    let console = Console {
                        out: std::io::stderr(),
                        out_is_terminal: std::io::stderr().is_terminal(),
                        err: std::io::stderr(),
                        quiet: globals.quiet,
                    };
                    let terminal = confirmation_terminal(
                        console,
                        name,
                        trusted,
                        || Tty::open(Purpose::Read),
                        Purpose::Read,
                    )?;
                    terminal
                        .map(|mut terminal| {
                            question(&mut terminal, Purpose::Read)?;
                            Ok::<_, anyhow::Error>(terminal)
                        })
                        .transpose()
                })?;
                match terminal {
                    Some(terminal) => terminal.answer_async().await,
                    None => Ok(true),
                }
            },
            |warning| {
                let _ = writeln!(io::stderr(), "{warning}");
            },
        )
        .await
        .inspect_err(|err| told_before_refusal(&mut std::io::stderr().lock(), err))?;
    warn_damaged(
        &mut std::io::stderr().lock(),
        &read.damaged,
        read.generation,
    );
    if !globals.quiet
        && let Some(newer) = read.newer
    {
        let at = escaped_path(Path::new(&read.at));
        let _ = writeln!(
            std::io::stderr(),
            "{at} holds generation {newer}, newer than the one selected."
        );
    }
    Ok(read)
}

#[derive(Clone, Copy)]
enum Purpose {
    Install,
    Read,
}

/// Ask for the phrase to recover with: the founding recipient's, or that of
/// any recipient.
fn ask(name: &str, recipient: bool) -> impl FnOnce() -> Result<Zeroizing<String>> + '_ {
    let what = if recipient {
        format!("Enter the recovery phrase of a recipient of \"{name}\": ")
    } else {
        format!("Enter the recovery mnemonic for \"{name}\": ")
    };
    move || {
        rpassword::prompt_password(what)
            .map(Zeroizing::new)
            .map_err(|err| {
                super::unanswered(&err, || {
                    anyhow!(
                        "The recovery phrase could not be asked for ({err}): recover from a terminal"
                    )
                })
            })
    }
}

/// Ask whether to install what a recovery is about to trust.
fn confirm_shown(shown: &str, quiet: bool) -> impl FnOnce(&Trusted) -> Result<bool> + '_ {
    move |trusted| {
        let console = Console {
            out_is_terminal: std::io::stdout().is_terminal(),
            out: std::io::stdout(),
            err: std::io::stderr(),
            quiet,
        };
        confirm_on(
            console,
            shown,
            trusted,
            || Tty::open(Purpose::Install),
            Purpose::Install,
        )
    }
}

/// Where a recovery tells what it is about to trust: standard output (`out`,
/// and whether it is a terminal), standard error (`err`), and whether the
/// command is quiet.
struct Console<O, E> {
    out: O,
    out_is_terminal: bool,
    err: E,
    quiet: bool,
}

/// The terminal a recovery asks on: what it is about to trust and the
/// question are written to it, and the answer is read from it.
trait Terminal: Write {
    /// Let go of what was typed on it and not read yet: an answer counts
    /// only when it was typed after the question.
    fn discard_typed(&mut self) -> std::io::Result<()>;
    /// The line typed on it next.
    fn answer(&mut self) -> std::io::Result<String>;
}

/// The controlling terminal, the one the mnemonic was asked on.
struct Tty(std::fs::File);

impl Tty {
    fn open(purpose: Purpose) -> Result<Self> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map(Self)
            .map_err(|err| match purpose {
                Purpose::Install => anyhow!(
                    "Whether to install the catalog could not be asked ({err}): recover from a \
                     terminal, or with --at-least. Nothing was installed"
                ),
                Purpose::Read => anyhow!(
                    "Whether to use the catalog could not be asked ({err}). Use a terminal or --at-least"
                ),
            })
    }
}

impl Tty {
    async fn answer_async(self) -> Result<bool> {
        let (answer, waiting) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let result = self.answer_until(|| answer.is_closed());
            let _ = answer.send(result);
        });
        waiting.await?
    }

    fn answer_until(mut self, cancelled: impl Fn() -> bool) -> Result<bool> {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

        // Use the private handle after writing the question. A nonblocking
        // read also covers input that disappears after select reports it.
        fcntl_setfl(&self.0, fcntl_getfl(&self.0)? | OFlags::NONBLOCK)?;
        let mut line = Vec::new();
        let mut bytes = [0; 1024];
        while !cancelled() {
            if !terminal_ready(self.0.as_raw_fd())? {
                continue;
            }
            let len = match self.0.read(&mut bytes) {
                Ok(len) => len,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            let read = bytes
                .get(..len)
                .context("the terminal returned an invalid length")?;
            if let Some((first, _)) = read.split_once(|byte| *byte == b'\n') {
                line.extend_from_slice(first);
                break;
            }
            if read.is_empty() {
                break;
            }
            line.extend_from_slice(read);
        }
        Ok(std::str::from_utf8(&line)?.trim() == "yes")
    }
}

// Darwin supports select on /dev/tty even though poll and kqueue cannot
// watch it. Bound the wait so dropping the receiver also stops the reader.
fn terminal_ready(fd: RawFd) -> io::Result<bool> {
    if usize::try_from(fd).map_or(true, |fd| fd >= libc::FD_SETSIZE) {
        return Err(io::Error::other(
            "terminal descriptor is out of range for select",
        ));
    }
    let mut timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    // SAFETY: The descriptor fits fd_set, all arguments are valid for the
    // duration of select, and null sets request neither writes nor exceptions.
    let ready = unsafe {
        let mut read: libc::fd_set = std::mem::zeroed();
        libc::FD_SET(fd, &raw mut read);
        libc::select(
            fd + 1,
            &raw mut read,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut timeout,
        )
    };
    if ready < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    Ok(ready > 0)
}

impl Write for Tty {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl Terminal for Tty {
    fn discard_typed(&mut self) -> std::io::Result<()> {
        rustix::termios::tcflush(&self.0, rustix::termios::QueueSelector::IFlush)
            .map_err(std::io::Error::from)
    }

    fn answer(&mut self) -> std::io::Result<String> {
        let mut line = String::new();
        std::io::BufReader::new(&self.0).read_line(&mut line)?;
        Ok(line)
    }
}

/// Whether the catalog that `trusted` tells of may be installed as the
/// backup `name`, told on `console`. A destination that shows a damaged head
/// (rolled back or replaced) is told on standard error whatever else is
/// done, also to a quiet command. Without a question (the generation given
/// with --at-least is reached) the report goes to standard output, unless
/// the command is quiet, and it is installed. With one, the report is
/// written to the terminal the question is asked on (`open`), right before
/// the question, and also to standard output unless that is a terminal,
/// where it is not repeated (whichever terminal it is); a report that cannot
/// be written to the terminal is no confirmation.
///
/// # Errors
/// Returns an error if the terminal cannot be opened, the report or the
/// question cannot be written to it, or the answer cannot be read.
fn confirm_on<T: Terminal>(
    console: Console<impl Write, impl Write>,
    name: &str,
    trusted: &Trusted,
    open: impl FnOnce() -> Result<T>,
    purpose: Purpose,
) -> Result<bool> {
    match confirmation_terminal(console, name, trusted, open, purpose)? {
        Some(mut terminal) => confirmed(&mut terminal, purpose),
        None => Ok(true),
    }
}

fn confirmation_terminal<T: Terminal>(
    mut console: Console<impl Write, impl Write>,
    name: &str,
    trusted: &Trusted,
    open: impl FnOnce() -> Result<T>,
    purpose: Purpose,
) -> Result<Option<T>> {
    let damaged = trusted.witnesses.iter().filter(|witness| {
        matches!(
            witness.seen,
            Witnessed::RolledBack { .. } | Witnessed::Replaced(_)
        )
    });
    warn_damaged(&mut console.err, damaged, trusted.generation);
    if !trusted.ask {
        if !console.quiet {
            let _ = told(&mut console.out, name, trusted, purpose);
        }
        return Ok(None);
    }
    if !console.out_is_terminal {
        // Kept where standard output goes, as a record of what was trusted.
        let _ = told(&mut console.out, name, trusted, purpose);
    }
    let mut terminal = open()?;
    told(&mut terminal, name, trusted, purpose).map_err(|err| match purpose {
        Purpose::Install => anyhow!(
            "What is about to be installed could not be shown on the terminal ({err}), so it was \
             not confirmed. Nothing was installed"
        ),
        Purpose::Read => anyhow!("The catalog report could not be shown on the terminal ({err}), so the catalog was not confirmed"),
    })?;
    Ok(Some(terminal))
}

/// Tell on `err` each of `damaged`, destinations that show a damaged head,
/// against `generation`, the one about to be installed.
fn warn_damaged<'a>(
    err: &mut impl Write,
    damaged: impl IntoIterator<Item = &'a Witness>,
    generation: u64,
) {
    for witness in damaged {
        let _ = writeln!(
            err,
            "Warning: {}: {}",
            crate::utils::format::escaped_text(&witness.name),
            witnessed(&witness.seen, generation)
        );
    }
}

/// Tell on `err` the destinations with a damaged head that a refused
/// recovery (`failed`) found and nothing told yet, before the refusal is
/// printed: those of a refusal by another destination before the
/// confirmation ([`Contradicted`]), which tells them otherwise, and those
/// found only in the look after the answer, whether that look refused
/// ([`AfterAnswer`]) or the installation then failed ([`InstallFailed`]).
fn told_before_refusal(err: &mut impl Write, failed: &anyhow::Error) {
    if let Some(refused) = failed.downcast_ref::<Contradicted>() {
        warn_damaged(err, &refused.damaged, refused.generation);
    }
    if let Some(after) = failed.downcast_ref::<AfterAnswer>() {
        warn_damaged(err, &after.damaged, after.generation);
    }
    if let Some(failed) = failed.downcast_ref::<InstallFailed>() {
        warn_damaged(err, &failed.damaged, failed.generation);
    }
}

/// Whether the line typed on `terminal` once the question is written there
/// is `yes`. What was typed before the question is let go first: a `yes`
/// typed ahead, with the mnemonic, answers nothing.
fn confirmed(terminal: &mut impl Terminal, purpose: Purpose) -> Result<bool> {
    question(terminal, purpose)?;
    Ok(terminal.answer()?.trim() == "yes")
}

fn question(terminal: &mut impl Terminal, purpose: Purpose) -> Result<()> {
    terminal.discard_typed()?;
    terminal.write_all(match purpose {
        Purpose::Install => b"Install it? Type yes to continue: ",
        Purpose::Read => b"Use it? Type yes to continue: ",
    })?;
    terminal.flush()?;
    Ok(())
}

/// What a recovery of the backup `name` is about to trust, as `trusted`
/// says, told before anything is installed.
fn told(
    out: &mut impl Write,
    name: &str,
    trusted: &Trusted,
    purpose: Purpose,
) -> std::io::Result<()> {
    let (verb, command, past) = match purpose {
        Purpose::Install => ("install", "recover", "installed"),
        Purpose::Read => ("use", "read", "used"),
    };
    let completed = trusted
        .completed_at
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .map_or_else(
            || "at a time not on record".to_string(),
            |at| format!("{}", at.strftime("%Y-%m-%d %H:%M:%S UTC")),
        );
    writeln!(
        out,
        "About to {verb} the catalog of \"{name}\" from {}:",
        escaped_path(Path::new(&trusted.at))
    )?;
    writeln!(
        out,
        "  catalog generation {}, latest version {}, completed {completed} (by the backup \
         host's clock)",
        trusted.generation, trusted.version
    )?;
    writeln!(out, "  completed versions: {}", trusted.completed_versions)?;
    if trusted.witnesses.is_empty() {
        writeln!(out, "  other destinations on record: none")?;
    } else {
        writeln!(out, "  other destinations on record:")?;
    }
    for witness in &trusted.witnesses {
        writeln!(
            out,
            "    {}: {}",
            crate::utils::format::escaped_text(&witness.name),
            witnessed(&witness.seen, trusted.generation)
        )?;
    }
    writeln!(
        out,
        "Nothing here proves this is the newest catalog: a destination can show an older one."
    )?;
    if let Some(code) = trusted.exactly {
        writeln!(
            out,
            "It matches the catalog code {code} given with --exactly and is {past} without asking."
        )?;
    } else if trusted.ask {
        writeln!(
            out,
            "If you noted a generation while the backup was healthy, {command} with --at-least \
             GENERATION."
        )?;
    } else {
        writeln!(
            out,
            "It reaches the generation given with --at-least: it is {past} without asking."
        )?;
    }
    out.flush()
}

/// What another destination shows, in words, against `generation`, the one
/// about to be installed.
fn witnessed(seen: &Witnessed, generation: u64) -> String {
    match seen {
        Witnessed::Same => format!("newest head generation {generation} (the same catalog)"),
        Witnessed::Other => format!(
            "generation {generation} of ANOTHER catalog of this backup: two catalogs were \
             published"
        ),
        Witnessed::Older(older) => format!("newest head generation {older} (older)"),
        Witnessed::Newer(newer) => format!("newest head generation {newer} (NEWER)"),
        Witnessed::RolledBack { found, floor } => format!(
            "ROLLED BACK: it holds {}, below generation {floor} this catalog knows of there \
             (the next run refuses it)",
            found.map_or_else(|| "no head".to_string(), |found| format!("head {found}"))
        ),
        Witnessed::Replaced(replaced) => format!(
            "REPLACED: head {replaced} there is not the one this catalog knows of (the next run \
             refuses it)"
        ),
        Witnessed::Empty => "no catalog published there".to_string(),
        Witnessed::NotChecked(why) => format!("not checked: {why}"),
    }
}

/// What a recovery says once the backup `name` was recovered.
fn report(out: &mut impl Write, name: &str, recovered: &Recovered) -> std::io::Result<()> {
    let version = recovered.version;
    let at = escaped_path(Path::new(&recovered.at));
    writeln!(
        out,
        "Recovered \"{name}\" from {at}: version {version} is its latest, as published there \
         (generation {}).",
        recovered.generation
    )?;
    match recovered.rebound.held {
        Some(held) if held == version => {
            writeln!(out, "{at} holds all chunks of version {version}.")?;
        }
        Some(held) => writeln!(
            out,
            "{at} holds all chunks of version {held}, not of version {version}: what it lacks \
             is restored from the other destinations, if they have it."
        )?,
        None => writeln!(
            out,
            "{at} holds no version whole: what it lacks is restored from the other \
             destinations, if they have it."
        )?,
    }
    if let Some(newer) = recovered.newer {
        writeln!(
            out,
            "{at} holds generation {newer} of the catalog, newer than the one recovered: runs \
             and repairs of this catalog write nothing there (restores read from it)."
        )?;
    }
    if let Some(moved_from) = &recovered.rebound.moved_from {
        let moved_from = crate::utils::format::escaped_text(moved_from);
        writeln!(
            out,
            "That destination was on record at {moved_from}; it is {at} now."
        )?;
    }
    for (was, detached) in &recovered.rebound.detached {
        let was = crate::utils::format::escaped_text(was);
        let add = if DestinationKind::detached_layout(detached) == Some(DestinationKind::S3) {
            "add it where it is (`backup edit {name} --to <s3-target>`)"
        } else {
            "add its disk where it is (`backup edit {name} --to <path>`)"
        }
        .replace("{name}", name);
        writeln!(
            out,
            "The destination on record at {was} is detached ({detached}): {add} and it is that \
             destination again, with its records."
        )?;
    }
    for removed in &recovered.rebound.removed {
        let removed = escaped_path(Path::new(removed));
        writeln!(
            out,
            "{removed} was on record where {at} is, and was never enrolled: it is removed."
        )?;
    }
    for unread in &recovered.unread {
        let unread = escaped_path(Path::new(unread));
        writeln!(
            out,
            "{unread} could not be looked at, to tell whether it is {at} under another name: it \
             stays as it is. If it is, remove it (`backup edit {name} --rm-id <number>`)."
        )?;
    }
    writeln!(out, "Destinations on record:")?;
    for destination in &recovered.destinations {
        let note = match destination.kind {
            DestinationKind::Detached => " (detached)",
            DestinationKind::S3 | DestinationKind::Filesystem => "",
        };
        writeln!(out, "  {}{note}", destination.display_label())?;
    }
    writeln!(
        out,
        "Stop the scheduled runs of the former host before this backup is run or repaired \
         here: a backup has one writer. Then run `backup verify {name}` (with --deep to read \
         all chunks) before relying on the other destinations."
    )?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        create::{CreateBackupRequest, created},
        lock::CatalogLock,
        recover::Witness,
        run::{IgnoreRules, RunBackupRequest, run},
        testing::TempRoot,
        wkey,
    };
    use std::fs;

    /// A terminal of the tests: what was written to it (`shown`), what was
    /// typed before the question (`ahead`) and after it (`typed`), where in
    /// `shown` what was typed ahead was let go, and whether an answer was
    /// read. Writes fail once `broken`.
    #[derive(Default)]
    struct Screen {
        shown: Vec<u8>,
        ahead: String,
        typed: String,
        discarded_at: Option<usize>,
        read: bool,
        broken: bool,
    }

    impl Screen {
        fn answering(typed: &str) -> Self {
            Self {
                typed: typed.to_string(),
                ..Self::default()
            }
        }

        fn shown(&self) -> Result<&str> {
            Ok(std::str::from_utf8(&self.shown)?)
        }
    }

    impl Write for Screen {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.broken {
                return Err(std::io::Error::other("the terminal is gone"));
            }
            self.shown.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Terminal for Screen {
        fn discard_typed(&mut self) -> std::io::Result<()> {
            self.ahead.clear();
            self.discarded_at = Some(self.shown.len());
            Ok(())
        }

        fn answer(&mut self) -> std::io::Result<String> {
            self.read = true;
            let source = if self.ahead.is_empty() {
                &self.typed
            } else {
                &self.ahead
            };
            Ok(source
                .split_inclusive('\n')
                .next()
                .unwrap_or("")
                .to_string())
        }
    }

    impl Terminal for &mut Screen {
        fn discard_typed(&mut self) -> std::io::Result<()> {
            (**self).discard_typed()
        }

        fn answer(&mut self) -> std::io::Result<String> {
            (**self).answer()
        }
    }

    const QUESTION: &str = "Install it? Type yes to continue: ";

    /// Only a typed `yes` confirms, once the question was asked; what was
    /// typed before the question is let go right before it.
    #[test]
    fn only_a_typed_yes_confirms() -> Result<()> {
        for (typed, yes) in [
            ("yes\n", true),
            (" yes \n", true),
            ("yes", true),
            ("y\n", false),
            ("YES\n", false),
            ("yes please\n", false),
            ("\n", false),
            ("", false),
        ] {
            let mut terminal = Screen::answering(typed);
            assert_eq!(
                confirmed(&mut terminal, Purpose::Install)?,
                yes,
                "{typed:?}"
            );
            assert_eq!(terminal.shown()?, QUESTION);
        }
        let mut terminal = Screen {
            ahead: "yes\n".to_string(),
            ..Screen::answering("\n")
        };
        assert!(
            !confirmed(&mut terminal, Purpose::Install)?,
            "a yes typed ahead confirmed"
        );
        assert_eq!(terminal.discarded_at, Some(0));
        Ok(())
    }

    /// What a recovery that has just been staged trusts, with `witnesses`.
    fn trusted(ask: bool, witnesses: Vec<Witness>) -> Trusted {
        Trusted {
            exactly: None,
            at: "/mnt/a".to_string(),
            generation: 4,
            version: 3,
            completed_at: Some(0),
            completed_versions: 3,
            witnesses,
            ask,
        }
    }

    /// A terminal that must not be opened.
    fn not_opened() -> Result<Screen> {
        Err(anyhow!("the terminal was opened"))
    }

    /// The report of `trusted`, as it is told.
    fn report_of(trusted: &Trusted) -> Result<String> {
        let mut told_out = Vec::new();
        told(&mut told_out, "t", trusted, Purpose::Install)?;
        Ok(String::from_utf8(told_out)?)
    }

    /// A question is asked on the terminal, after the report written there,
    /// also for a quiet command and whatever standard output is: only the
    /// answer typed there confirms. Standard output keeps the report too,
    /// unless it is a terminal, which shows it already.
    #[test]
    fn a_question_is_asked_after_the_report_on_its_terminal() -> Result<()> {
        let asked = trusted(true, Vec::new());
        let report = report_of(&asked)?;
        for (answer, yes) in [("yes\n", true), ("no\n", false), ("", false)] {
            for (quiet, out_is_terminal) in [(true, false), (false, false), (false, true)] {
                let (mut out, mut err) = (Vec::new(), Vec::new());
                let mut terminal = Screen::answering(answer);
                let console = Console {
                    out: &mut out,
                    out_is_terminal,
                    err: &mut err,
                    quiet,
                };
                let confirmed =
                    confirm_on(console, "t", &asked, || Ok(&mut terminal), Purpose::Install)?;
                assert_eq!(confirmed, yes, "{answer:?}");
                assert!(terminal.read);
                assert_eq!(terminal.shown()?, format!("{report}{QUESTION}"));
                assert_eq!(terminal.discarded_at, Some(report.len()));
                let printed = if out_is_terminal { "" } else { report.as_str() };
                assert_eq!(String::from_utf8(out)?, printed);
                assert_eq!(err, Vec::<u8>::new());
            }
        }
        Ok(())
    }

    /// A report that cannot be written to the terminal is no confirmation,
    /// and no answer is read.
    #[test]
    fn a_report_not_shown_on_the_terminal_confirms_nothing() -> Result<()> {
        let asked = trusted(true, Vec::new());
        let mut terminal = Screen {
            broken: true,
            ..Screen::answering("yes\n")
        };
        let console = Console {
            out: Vec::new(),
            out_is_terminal: false,
            err: Vec::new(),
            quiet: false,
        };
        let Err(err) = confirm_on(console, "t", &asked, || Ok(&mut terminal), Purpose::Install)
        else {
            return Err(anyhow!("confirmed without the report on the terminal"));
        };
        assert!(format!("{err:#}").contains("not confirmed"), "{err:#}");
        assert!(!terminal.read);
        Ok(())
    }

    /// Once the generation given with --at-least is reached nothing is
    /// asked and the terminal is not opened: the report goes to standard
    /// output, and nothing at all to a quiet command.
    #[test]
    fn nothing_is_asked_once_at_least_is_reached() -> Result<()> {
        let reached = trusted(false, Vec::new());
        for quiet in [false, true] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let console = Console {
                out: &mut out,
                out_is_terminal: false,
                err: &mut err,
                quiet,
            };
            assert!(confirm_on(
                console,
                "t",
                &reached,
                not_opened,
                Purpose::Install
            )?);
            let printed = if quiet {
                String::new()
            } else {
                report_of(&reached)?
            };
            assert_eq!(String::from_utf8(out)?, printed);
            assert_eq!(err, Vec::<u8>::new());
        }
        Ok(())
    }

    /// A destination that shows a damaged head is told on standard error,
    /// also to a quiet command that is asked nothing; one that does not is
    /// not.
    #[test]
    fn a_damaged_witness_is_always_told() -> Result<()> {
        let witness = |name: &str, seen| Witness {
            name: name.to_string(),
            seen,
        };
        let reached = trusted(
            false,
            vec![
                witness(
                    "/mnt/b",
                    Witnessed::RolledBack {
                        found: Some(1),
                        floor: 2,
                    },
                ),
                witness("/mnt/c", Witnessed::Replaced(2)),
                witness("/mnt/d", Witnessed::Older(3)),
            ],
        );
        let mut err = Vec::new();
        let console = Console {
            out: Vec::new(),
            out_is_terminal: false,
            err: &mut err,
            quiet: true,
        };
        assert!(confirm_on(
            console,
            "t",
            &reached,
            not_opened,
            Purpose::Install
        )?);
        let warned = String::from_utf8(err)?;
        let lines: Vec<&str> = warned.lines().collect();
        assert_eq!(lines.len(), 2, "{warned}");
        assert!(
            lines
                .first()
                .is_some_and(|line| line.starts_with("Warning: /mnt/b: ROLLED BACK")),
            "{warned}"
        );
        assert!(
            lines
                .get(1)
                .is_some_and(|line| line.starts_with("Warning: /mnt/c: REPLACED")),
            "{warned}"
        );
        Ok(())
    }

    /// A recovery refused for another destination (a newer one) tells the
    /// destinations with a damaged head on standard error first, as the
    /// confirmation would have; any other error tells nothing.
    #[test]
    fn a_refusal_does_not_hide_a_damaged_witness() -> Result<()> {
        let witness = |name: &str, seen| Witness {
            name: name.to_string(),
            seen,
        };
        let witnesses = [
            witness("/mnt/b", Witnessed::Newer(3)),
            witness(
                "/mnt/c",
                Witnessed::RolledBack {
                    found: None,
                    floor: 1,
                },
            ),
            witness("/mnt/d", Witnessed::Older(1)),
        ];
        let Err(refused) = crate::engine::recover::uncontradicted(&witnesses, 2, "/mnt/a") else {
            return Err(anyhow!("a newer witness did not refuse"));
        };
        let mut err = Vec::new();
        told_before_refusal(&mut err, &anyhow::Error::new(refused).context("staging"));
        let warned = String::from_utf8(err)?;
        assert_eq!(
            warned,
            "Warning: /mnt/c: ROLLED BACK: it holds no head, below generation 1 this catalog \
             knows of there (the next run refuses it)\n",
        );

        let mut err = Vec::new();
        told_before_refusal(&mut err, &anyhow!("another error"));
        assert_eq!(err, Vec::<u8>::new());
        Ok(())
    }

    /// A recovery refused in the look after the answer tells, before the
    /// refusal, the destinations found damaged only in that look, whatever
    /// the reason of the refusal.
    #[test]
    fn a_refusal_after_the_answer_tells_the_witnesses_damaged_meanwhile() -> Result<()> {
        let after = |reason: anyhow::Error| {
            reason.context(AfterAnswer {
                damaged: vec![Witness {
                    name: "/mnt/c".to_string(),
                    seen: Witnessed::Replaced(2),
                }],
                generation: 2,
                install: true,
            })
        };
        let Err(mut refused) = crate::engine::recover::uncontradicted(
            &[Witness {
                name: "/mnt/b".to_string(),
                seen: Witnessed::Newer(3),
            }],
            2,
            "/mnt/a",
        ) else {
            return Err(anyhow!("a newer witness did not refuse"));
        };
        refused.damaged.clear();
        for reason in [
            anyhow::Error::new(refused),
            anyhow!("the selected head was retired during recovery"),
        ] {
            let failed = after(reason);
            assert!(
                format!("{failed:#}").starts_with("Nothing was installed"),
                "{failed:#}"
            );
            let mut err = Vec::new();
            told_before_refusal(&mut err, &failed);
            assert_eq!(
                String::from_utf8(err)?,
                "Warning: /mnt/c: REPLACED: head 2 there is not the one this catalog knows of \
                 (the next run refuses it)\n",
            );
        }
        Ok(())
    }

    /// An installation that fails once the look after the answer found a
    /// damaged destination tells it before the error, which stays the
    /// installation's own.
    #[test]
    fn a_failed_installation_tells_the_witnesses_damaged_meanwhile() -> Result<()> {
        let failed = anyhow::Error::new(InstallFailed {
            damaged: vec![Witness {
                name: "/mnt/c".to_string(),
                seen: Witnessed::Replaced(2),
            }],
            generation: 2,
            error: anyhow!("A backup with the name 't' already exists"),
        });
        assert_eq!(
            format!("{failed:#}"),
            "A backup with the name 't' already exists"
        );
        let mut err = Vec::new();
        told_before_refusal(&mut err, &failed);
        assert_eq!(
            String::from_utf8(err)?,
            "Warning: /mnt/c: REPLACED: head 2 there is not the one this catalog knows of (the \
             next run refuses it)\n",
        );
        Ok(())
    }

    /// The issue's check: a recovery on a fresh host prints, before it
    /// installs anything, the catalog generation, the latest version and the
    /// time that version was completed (by the backup host's clock), which
    /// it is about to trust.
    #[tokio::test]
    async fn a_recovery_on_a_fresh_host_prints_the_version_and_time_it_trusts() -> Result<()> {
        let tmp = TempRoot::new()?;
        let (cfg, src, dest) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("dest"),
        );
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"kept")?;
        let phrase = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?
        .recovery_phrase;
        let keys = wkey::cached_keys(&cfg, "t")?;
        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;
        let completed: i64 = rusqlite::Connection::open(cfg.join("t.db"))?.query_row(
            "SELECT completed_at FROM Versions WHERE version_id = 1",
            [],
            |row| row.get(0),
        )?;
        let at = jiff::Timestamp::from_second(completed)?;

        let fresh = tmp.path().join("fresh");
        crate::engine::create::make_config_dir(&fresh)?;
        let mut printed = Vec::new();
        Recovery::begin(&fresh, "t")?
            .recover(
                &dest.to_string_lossy(),
                crate::engine::recover::Selection::default(),
                move || Ok(Zeroizing::new(phrase)),
                |trusted| {
                    told(&mut printed, "t", trusted, Purpose::Install)?;
                    Ok(true)
                },
            )
            .await?;
        let printed = String::from_utf8(printed)?;
        let expected = [
            format!(
                "About to install the catalog of \"t\" from {}:",
                dest.to_string_lossy()
            ),
            format!(
                "  catalog generation 1, latest version 1, completed {} (by the backup host's \
                 clock)",
                at.strftime("%Y-%m-%d %H:%M:%S UTC")
            ),
            "  completed versions: 1".to_string(),
            "  other destinations on record: none".to_string(),
            "Nothing here proves this is the newest catalog: a destination can show an older one."
                .to_string(),
            "If you noted a generation while the backup was healthy, recover with --at-least \
             GENERATION."
                .to_string(),
        ];
        assert_eq!(printed.lines().collect::<Vec<_>>(), expected, "{printed}");
        Ok(())
    }

    /// What another destination shows is told in words, with the number to
    /// compare.
    #[test]
    fn what_another_destination_shows_is_told() {
        assert_eq!(
            witnessed(&Witnessed::Newer(45), 42),
            "newest head generation 45 (NEWER)"
        );
        assert_eq!(
            witnessed(&Witnessed::Same, 42),
            "newest head generation 42 (the same catalog)"
        );
        assert!(
            witnessed(
                &Witnessed::RolledBack {
                    found: Some(38),
                    floor: 41
                },
                42
            )
            .starts_with("ROLLED BACK: it holds head 38, below generation 41")
        );
    }
}
