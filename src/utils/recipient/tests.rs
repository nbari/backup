use super::*;
use crate::utils::{crypto::backup_keys, tag::CatalogKey};
use anyhow::Context as _;
use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

const FOUNDING_PHRASE: &str = "abandon abandon abandon abandon abandon abandon \
                               abandon abandon abandon abandon abandon about";
const OTHER_PHRASE: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

/// The recipient string of [`OTHER_PHRASE`] and the reference of the backup
/// of [`FOUNDING_PHRASE`], as this implementation made them once: the
/// strings are what they were.
const KNOWN_RECIPIENT: &str = concat!(
    "backup-recipient-",
    "e491e726e81bac3a9d00c9c8c71cca5604a5668f01291d755c242c9fbbb73c7d",
    "34ffcc57",
);
const KNOWN_REFERENCE: &str = concat!(
    "backup-ref-",
    "f8a59c8106fa4f592661c3ba48f77ccc2956dae5a87e559202fa9fbd76905852",
    "5cf12c7cbdfb56db9fb995b7a278cc01",
    "36581cbc",
);

fn identity(phrase: &str) -> Result<Identity> {
    Ok(backup_keys(&Mnemonic::parse_in_normalized(Language::English, phrase)?)?.identity)
}

fn message<T: fmt::Debug>(result: Result<T>) -> Result<String> {
    Ok(result
        .err()
        .context("a string that is not one was taken")?
        .to_string())
}

#[test]
fn the_strings_are_the_known_answers() -> Result<()> {
    let recipient = identity(OTHER_PHRASE)?;
    assert_eq!(recipient_string(&recipient.public_key), KNOWN_RECIPIENT);
    let backup = identity(FOUNDING_PHRASE)?;
    assert_eq!(Reference::of(&backup).to_string(), KNOWN_REFERENCE);
    Ok(())
}

#[test]
fn a_recipient_string_gives_its_key_back() -> Result<()> {
    let recipient = identity(OTHER_PHRASE)?;
    let text = recipient_string(&recipient.public_key);
    assert_eq!(text.len(), RECIPIENT_LEN);
    assert_eq!(parse_recipient(&text)?, recipient.public_key);
    // As it is pasted: with a line end, spaces, or in capitals.
    assert_eq!(
        parse_recipient(&format!(" {text}\n"))?,
        recipient.public_key
    );
    let shouted = format!(
        "{RECIPIENT_PREFIX}{}",
        text.strip_prefix(RECIPIENT_PREFIX)
            .context("no prefix")?
            .to_uppercase()
    );
    assert_eq!(parse_recipient(&shouted)?, recipient.public_key);
    Ok(())
}

#[test]
fn a_reference_commits_to_the_keys_of_its_backup() -> Result<()> {
    let backup = identity(FOUNDING_PHRASE)?;
    let reference = Reference::of(&backup);
    let text = reference.to_string();
    assert_eq!(text.len(), REFERENCE_LEN);
    let parsed = Reference::parse(&text)?;
    assert_eq!(parsed, reference);
    assert_eq!(parsed.public_key(), &backup.public_key);
    assert!(parsed.matches(&backup.naming_key, backup.catalog_key.as_bytes()));
    // Another naming key, another catalog key, or the keys of another backup.
    let other = identity(OTHER_PHRASE)?;
    assert!(!parsed.matches(&other.naming_key, backup.catalog_key.as_bytes()));
    assert!(!parsed.matches(&backup.naming_key, other.catalog_key.as_bytes()));
    assert!(!Reference::of(&other).matches(&backup.naming_key, backup.catalog_key.as_bytes()));
    // One key changed by one bit.
    let mut naming = *backup.naming_key;
    naming[0] ^= 1;
    assert!(!parsed.matches(&naming, backup.catalog_key.as_bytes()));
    // The reference tells nothing of the keys but through the commitment.
    let keys_hex = [
        hex::encode(*backup.naming_key),
        hex::encode(backup.catalog_key.as_bytes()),
    ];
    assert!(keys_hex.iter().all(|key| !text.contains(&key[..8])));
    Ok(())
}

/// Every refusal of a recipient string, each with its message, and never
/// what was given in it.
#[test]
fn a_recipient_string_that_is_not_one_is_refused() -> Result<()> {
    let recipient = identity(OTHER_PHRASE)?;
    let good = recipient_string(&recipient.public_key);
    let reference = Reference::of(&identity(FOUNDING_PHRASE)?).to_string();
    let mut typo = good.clone().into_bytes();
    let last = typo.last_mut().context("empty")?;
    *last = if *last == b'0' { b'1' } else { b'0' };
    let typo = String::from_utf8(typo)?;
    let mut key_typo = good.clone().into_bytes();
    let first = key_typo
        .get_mut(RECIPIENT_PREFIX.len())
        .context("short string")?;
    *first = if *first == b'0' { b'1' } else { b'0' };
    let key_typo = String::from_utf8(key_typo)?;
    // A point of low order (zero), with a check that matches it.
    let zero = recipient_string(&PublicKey::from([0; 32]));
    let cases = [
        (
            reference.as_str(),
            "This is a backup reference, not a recipient string",
        ),
        (FOUNDING_PHRASE, "starts with \"backup-recipient-\""),
        ("recipient-0011", "starts with \"backup-recipient-\""),
        (
            good.get(..good.len() - 2).context("short")?,
            "is 89 characters long; this is 87",
        ),
        (&format!("{good}00"), "is 89 characters long; this is 91"),
        (
            &format!("{RECIPIENT_PREFIX}{}", "zz".repeat(36)),
            "is hexadecimal after",
        ),
        (&typo, "mistyped"),
        (&key_typo, "mistyped"),
        (&zero, "not one a key can be wrapped to"),
    ];
    for (given, expected) in cases {
        let told = message(parse_recipient(given))?;
        assert!(told.contains(expected), "{given}: {told}");
        assert!(
            given.len() < 8 || !told.contains(given.trim()),
            "{given}: {told}"
        );
    }
    Ok(())
}

/// Every refusal of a reference, each with its message.
#[test]
fn a_reference_that_is_not_one_is_refused() -> Result<()> {
    let backup = identity(FOUNDING_PHRASE)?;
    let good = Reference::of(&backup).to_string();
    let recipient = recipient_string(&identity(OTHER_PHRASE)?.public_key);
    let mut typo = good.clone().into_bytes();
    let at = REFERENCE_PREFIX.len() + 64 + 3;
    let byte = typo.get_mut(at).context("short reference")?;
    *byte = if *byte == b'0' { b'1' } else { b'0' };
    let typo = String::from_utf8(typo)?;
    let zero = Reference {
        public_key: PublicKey::from([0; 32]),
        commitment: [5; COMMITMENT_LEN],
    }
    .to_string();
    let cases = [
        (
            recipient.as_str(),
            "This is a recipient string, not a backup reference",
        ),
        ("ref-00", "starts with \"backup-ref-\""),
        (
            good.get(..good.len() - 1).context("short")?,
            "is 115 characters long; this is 114",
        ),
        (
            &format!("{REFERENCE_PREFIX}{}", "g".repeat(104)),
            "is hexadecimal after",
        ),
        (&typo, "mistyped"),
        (&zero, "not one a key can be wrapped to"),
    ];
    for (given, expected) in cases {
        let told = message(Reference::parse(given))?;
        assert!(told.contains(expected), "{given}: {told}");
    }
    Ok(())
}

/// A key that matches the commitment of no backup: the check only stands
/// for the commitment it was made of.
#[test]
fn a_reference_of_other_keys_does_not_match() -> Result<()> {
    let backup = identity(FOUNDING_PHRASE)?;
    let forged = Identity {
        public_key: backup.public_key,
        naming_key: Zeroizing::new([7; 32]),
        catalog_key: CatalogKey::from(Zeroizing::new([9; 32])),
    };
    let reference = Reference::parse(&Reference::of(&backup).to_string())?;
    assert!(!reference.matches(&forged.naming_key, forged.catalog_key.as_bytes()));
    Ok(())
}

/// Other spellings of a key are told from the one X25519 writes, at the
/// boundary and with the top bit set.
#[test]
fn only_the_canonical_spelling_of_a_key_is_added() -> Result<()> {
    let good = identity(OTHER_PHRASE)?.public_key;
    assert_eq!(parse_new_recipient(&recipient_string(&good))?, good);

    let mut top_bit = good.to_bytes();
    top_bit[31] |= 0x80;
    // 2^255 - 19 + 9 is another spelling of the base point, 9.
    let mut above = [0xff; 32];
    above[0] = 0xf6;
    above[31] = 0x7f;
    for key in [top_bit, above] {
        let text = recipient_string(&PublicKey::from(key));
        // Removing one that an earlier release added still finds it.
        assert_eq!(parse_recipient(&text)?.to_bytes(), key);
        let told = message(parse_new_recipient(&text))?;
        assert!(
            told.contains("was not made by `backup recipient`"),
            "{told}"
        );
        assert!(!told.contains(&text), "{told}");
    }

    let mut prime = [0xff; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    assert!(!canonical(&prime));
    prime[0] = 0xec;
    assert!(canonical(&prime));
    assert!(canonical(&[0; 32]));
    assert!(!canonical(&[0xff; 32]));
    Ok(())
}
