use crate::{
    cli::{
        actions::{Action, new::print_recovery_phrase},
        globals::GlobalArgs,
    },
    engine::recipients::parse_phrase,
    format1::{tree::Root, words::Words},
};
use anyhow::{Result, anyhow};
use std::io::Write;
use zeroize::Zeroizing;

/// What the recipient is told to do with the line.
const ADVICE: &str = "Give the backup-recipient line to the owner of the backup, and compare the \
                      fingerprint with them another way, such as by phone. Keep your phrase \
                      offline; never type it on their machine.";

/// Handle the recipient action.
///
/// # Errors
/// Returns an error if the phrase cannot be asked for or is not one, or the
/// output cannot be written.
pub fn handle(action: &Action, globals: &GlobalArgs) -> Result<()> {
    if let Action::Recipient { new } = action {
        handle_to(
            *new,
            globals.quiet,
            &mut std::io::stdout().lock(),
            ask_own_phrase,
        )?;
    }
    Ok(())
}

/// Print the recipient string of the phrase `ask` gives, or of a new phrase
/// (printed first) when `new`. Only the public key of the phrase is derived:
/// a recipient's phrase is a phrase of its own.
fn handle_to(
    new: bool,
    quiet: bool,
    out: &mut impl Write,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<()> {
    let words = if new {
        let words = Words::generate()?;
        print_recovery_phrase(
            out,
            words.to_text()?.expose(),
            "Write these words down and keep them off this machine. You need them to use this recipient's access.",
        )?;
        writeln!(out)?;
        words
    } else {
        parse_phrase(&ask()?)?
    };
    let key = Root::from_words(words)?.recipient_key()?;
    writeln!(out, "{}", key.to_recipient_text()?)?;
    if !quiet {
        writeln!(out, "Fingerprint: {}", key.fingerprint())?;
        writeln!(out, "{ADVICE}")?;
    }
    out.flush()?;
    Ok(())
}

fn ask_own_phrase() -> Result<Zeroizing<String>> {
    rpassword::prompt_password("Enter your recovery phrase: ")
        .map(Zeroizing::new)
        .map_err(|err| {
            anyhow!(
                "The recovery phrase could not be asked for ({err}): run `backup recipient` \
                 from a terminal, or `backup recipient --new` to make a phrase"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format1::kem::RecipientKey;

    const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";

    fn given(phrase: &str) -> impl FnOnce() -> Result<Zeroizing<String>> {
        let phrase = Zeroizing::new(phrase.to_string());
        move || Ok(phrase)
    }

    /// The string printed is the recipient string of the phrase given, and
    /// the phrase is not printed.
    #[test]
    fn the_string_of_the_phrase_is_printed_and_not_the_phrase() -> Result<()> {
        let mut out = Vec::new();
        handle_to(false, false, &mut out, given(PHRASE))?;
        let out = String::from_utf8(out)?;
        let mut lines = out.lines();
        let line = lines.next().ok_or_else(|| anyhow!("nothing printed"))?;
        let public_key = Root::from_words(parse_phrase(PHRASE)?)?.recipient_key()?;
        assert_eq!(
            RecipientKey::from_recipient_text(line)?.as_bytes(),
            public_key.as_bytes()
        );
        assert_eq!(
            lines.next(),
            Some(format!("Fingerprint: {}", public_key.fingerprint()).as_str())
        );
        assert!(
            lines.next() == Some(ADVICE),
            "the advice is not the third line"
        );
        assert!(!out.contains("legal"));

        // Quiet: the line alone.
        let mut quiet = Vec::new();
        handle_to(false, true, &mut quiet, given(PHRASE))?;
        assert!(
            String::from_utf8(quiet)? == format!("{line}\n"),
            "more than the line was printed"
        );
        Ok(())
    }

    /// A new phrase is printed once, and the string printed is its own.
    #[test]
    fn a_new_phrase_is_printed_with_its_string() -> Result<()> {
        let mut out = Vec::new();
        handle_to(true, true, &mut out, || Err(anyhow!("not asked")))?;
        let out = String::from_utf8(out)?;
        let phrase = out
            .lines()
            .find_map(|line| line.strip_prefix("[ ")?.strip_suffix(" ]"))
            .ok_or_else(|| anyhow!("no phrase printed"))?;
        assert_eq!(phrase.split_whitespace().count(), 24);
        assert!(
            crate::cli::actions::new::tests::numbers(&out, phrase),
            "the numbered list is not the phrase"
        );
        assert!(out.contains("You need them to use this recipient's access."));
        assert!(!out.contains("this backup"));
        let public_key = Root::from_words(parse_phrase(phrase)?)?.recipient_key()?;
        let line = out
            .lines()
            .find(|line| line.starts_with("backup-recipient-"))
            .ok_or_else(|| anyhow!("no recipient string"))?;
        assert_eq!(
            RecipientKey::from_recipient_text(line)?.as_bytes(),
            public_key.as_bytes()
        );
        Ok(())
    }

    #[test]
    fn what_is_not_a_phrase_is_refused() {
        let mut out = Vec::new();
        let err = handle_to(false, false, &mut out, given("not a phrase at all"));
        assert!(
            err.is_err_and(|err| err.to_string().contains(
                "The 24 recovery words are invalid. Rerun the command and enter the complete phrase, \
                 all its words in order."
            )),
            "a phrase that is not one was taken"
        );
        assert!(out.is_empty(), "something was printed");
    }
}
