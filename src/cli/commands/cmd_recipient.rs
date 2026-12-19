use clap::{Arg, ArgAction, Command};

pub fn command() -> Command {
    Command::new("recipient")
        .about("Print the recipient string of your phrase, for the owner of a backup to add you")
        .long_about(
            "Print the recipient string of your recovery phrase: the line the owner of a backup \
             gives to `backup edit NAME --add-recipient` to add you as a recipient.\n\n\
             Run it on your own machine. It asks for your phrase on the terminal (not shown as \
             it is typed), or with --new makes a new 12-word phrase and prints it once. It \
             needs no backup, no configuration directory and no lock, and writes nothing. The \
             recipient string tells only the public key of the phrase.\n\n\
             A recipient is a co-owner of the backup, not a reader: with their phrase and the \
             backup reference the owner gives them, they can recover the backup's catalog from \
             a destination and restore, and they hold the keys that name its content and \
             authenticate its catalogs, with which they can also run it, publish its catalog \
             and add or remove recipients. Removing a recipient later does not take that back.",
        )
        .arg(
            Arg::new("new")
                .long("new")
                .help("Make a new 12-word phrase, print it once, then its recipient string")
                .action(ArgAction::SetTrue),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_is_a_flag() -> anyhow::Result<()> {
        let matches = command().try_get_matches_from(["recipient"])?;
        assert!(!matches.get_flag("new"));
        let matches = command().try_get_matches_from(["recipient", "--new"])?;
        assert!(matches.get_flag("new"));
        assert!(
            command()
                .try_get_matches_from(["recipient", "phrase"])
                .is_err()
        );
        Ok(())
    }
}
