use std::collections::BTreeMap;

use ed25519_dalek::Signer;
use serde_json::Value;
use subtle::ConstantTimeEq;

use super::{
    TestResult, bin, get, hex, number, source, streams::collect, string, target, txt, vectors,
};
use crate::format1::hpke::{
    ExportWrap, Member, Mode, Role, SessionWrap, Slot, SlotBinding, SlotKeys, new_export, schedule,
    seal,
};
use crate::format1::kem::{RecipientKey, SharedSecret};
use crate::format1::random::{self, Kind, draw_for_test};
use crate::format1::sealed_stream::StreamLength;
use crate::format1::sign::{
    BackupId, CertificateMessage, CompositeSignature, FounderIdentity, HeadMessage,
    WriterPublicKey, WriterSigningKey, composite_input, encode_signature, verify_for_test,
};
use crate::format1::text::{BrowseCredential, CatalogCode, KeyFile, SecretText, WriterCredential};
use crate::format1::tree::{
    Codec, ContentIdKey, DestinationId, Epoch, ExportId, FounderRoot, Generation, KemSeed,
    KeyIdent, ManifestSalt, Root, SessionIdent, SessionKey, Term, TermSalt, WrapSecret,
};
use crate::format1::words::{Words, derive_seed};
use crate::format1::{Error, bytes, field, hkdf};

const RANDOM: [(&str, Kind); 12] = [
    ("term salt", Kind::TermSalt),
    ("destination id", Kind::DestinationId),
    ("manifest salt", Kind::ManifestSalt),
    ("pack salt", Kind::PackSalt),
    ("pack padding", Kind::PackPadding),
    ("canary", Kind::Canary),
    ("session", Kind::Session),
    ("pack key id", Kind::PackKeyId),
    ("piece key", Kind::PieceKey),
    ("export", Kind::Export),
    ("encapsulation", Kind::Encapsulation),
    ("words", Kind::Words),
];

fn values() -> TestResult<&'static serde_json::Map<String, Value>> {
    get(vectors()?, "done")?
        .as_object()
        .ok_or_else(|| "missing fixture cases".into())
}

pub(super) fn group(kind: &str, count: usize) -> TestResult<Vec<&'static str>> {
    let names: Vec<_> = values()?
        .iter()
        .filter(|(_, value)| value.get("kind").and_then(Value::as_str) == Some(kind))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(names.len(), count, "{kind}");
    Ok(names)
}

fn expected(name: &str) -> TestResult<Vec<u8>> {
    hex(target(name)?)
}

fn check(name: &str, actual: &[u8]) -> TestResult {
    assert!(actual == expected(name)?, "fixture {name}");
    Ok(())
}

fn check_content_id(key: &ContentIdKey) -> TestResult {
    let data = bin(source("file.many_id")?, "data")?;
    let (first, rest) = data.split_at_checked(3).ok_or("short content ID vector")?;
    let mut hasher = key.hasher();
    hasher.update(first);
    for piece in rest.chunks(127) {
        hasher.update(piece);
    }
    let actual = hasher.finalize();
    assert_eq!(actual, key.identify(&data));
    check("file.many_id", actual.as_bytes())
}

pub(super) fn phrase(name: &str) -> TestResult<Words> {
    Ok(Words::parse(SecretText::new(
        string(target(name)?)?.to_owned(),
    ))?)
}

fn root(name: &str) -> TestResult<FounderRoot> {
    Ok(FounderRoot::from_seed(
        phrase(&format!("{name}.words"))?.into_seed()?,
    )?)
}

fn term(number: u32) -> TestResult<Term> {
    Ok(Term::new(number)?)
}

fn id() -> TestResult<BackupId> {
    Ok(BackupId::parse(&expected("backup_id")?)?)
}

fn salt() -> TestResult<TermSalt> {
    Ok(TermSalt::parse(&expected("random.term salt")?)?)
}

fn seed(name: &str) -> TestResult<KemSeed> {
    Ok(KemSeed::from_bytes(bytes(&expected(name)?)?))
}

#[test]
fn words_and_roots() -> TestResult {
    assert_eq!(group("mnemonic", 4)?.len(), 4);
    assert_eq!(group("mnemonic_input", 1)?.len(), 1);
    assert_eq!(group("mnemonic_refusal", 3)?.len(), 3);
    assert_eq!(group("seed", 3)?.len(), 3);
    assert_eq!(group("extract", 3)?.len(), 3);
    for role in ["founder", "coowner", "reader"] {
        let label = format!("{role}.words");
        let words = phrase(&label)?;
        assert_eq!(
            words.entropy_for_test().as_slice(),
            bin(source(&label)?, "entropy")?
        );
        assert!(
            words.to_text()?.expose() == string(target(&label)?)?,
            "{label}"
        );
        let seed = words.into_seed()?;
        check(&format!("{role}.seed"), seed.bytes())?;
        let root = Root::from_seed(seed)?;
        check(&format!("{role}.prk"), root.bytes())?;
        let kem = root.kem_seed()?;
        check(&format!("{role}.kem_seed"), kem.bytes())?;
        check(
            &format!("{role}.xwing_public"),
            kem.public_key()?.as_bytes(),
        )?;
    }
    let founder = string(target("founder.words")?)?;
    let input = format!(
        "\r\n {}\t\x0c",
        founder.replace(' ', " \t  ").to_ascii_uppercase()
    );
    check_secret_text(
        Words::parse(SecretText::new(input))?.to_text()?.expose(),
        string(target("words.ascii_whitespace")?)?,
    );
    let input = txt(source("words.vertical_tab")?, "text")?.to_owned();
    check_secret_text(
        Words::parse(SecretText::new(input))?.to_text()?.expose(),
        string(target("words.vertical_tab")?)?,
    );
    let unicode = founder
        .chars()
        .map(|ch| {
            if ch == ' ' {
                '\u{3000}'
            } else {
                char::from_u32(u32::from(ch) + 0xfee0).unwrap_or(ch)
            }
        })
        .collect();
    check_secret_text(
        Words::parse(SecretText::new(unicode))?.to_text()?.expose(),
        founder,
    );
    let (stem, _) = founder.rsplit_once(' ').ok_or("word separator")?;
    for (name, input, error) in [
        (
            "words.bad_checksum",
            format!(
                "{stem} {}",
                txt(source("words.bad_checksum")?, "replace_last")?
            ),
            Error::Checksum,
        ),
        (
            "words.bad_word",
            format!("{stem} {}", txt(source("words.bad_word")?, "replace_last")?),
            Error::UnknownWord,
        ),
        ("words.bad_count", stem.to_owned(), Error::WordCount),
        ("extra word", format!("{founder} abandon"), Error::WordCount),
        (
            "non-ASCII word",
            format!("{stem} ábaco"),
            Error::UnknownWord,
        ),
    ] {
        assert_eq!(
            Words::parse(SecretText::new(input.clone())).err(),
            Some(error),
            "{name}"
        );
        let error = Words::parse(SecretText::new(input.clone()))
            .err()
            .ok_or("accepted invalid phrase")?;
        assert!(!format!("{error} {error:?}").contains(&input));
    }
    let p = source("published.bip39")?;
    let p_salt = format!("mnemonic{}", txt(p, "passphrase")?);
    check(
        "published.bip39",
        derive_seed(txt(p, "phrase")?, p_salt.as_bytes()).bytes(),
    )?;
    Ok(())
}

#[test]
fn random_values() -> TestResult {
    let inputs = get(vectors()?, "inputs")?;
    let draw32 = bin(inputs, "draw.32")?;
    let draw64 = bin(inputs, "draw.64")?;
    for (label, kind) in RANDOM {
        let input = if kind == Kind::Encapsulation {
            &draw64
        } else {
            &draw32
        };
        let actual = draw_for_test(kind, input)?;
        check(&format!("random.{label}"), &actual)?;
    }
    let separation = source("random.kind_separation")?;
    let covered = get(separation, "covers")?
        .as_array()
        .ok_or("kind inventory")?;
    assert_eq!(covered.len(), RANDOM.len());
    assert_eq!(txt(separation, "draw")?, "draw.32");
    assert!(super::flag(
        target("random.kind_separation")?,
        "nonidentical_prefixes"
    )?);
    let mut prefixes = BTreeMap::new();
    let mut standard_prefixes = BTreeMap::new();
    for (label, kind) in RANDOM.into_iter().rev() {
        assert!(covered.iter().any(|value| value.as_str() == Some(label)));
        let input = [0x93; 64];
        let input = if kind == Kind::Encapsulation {
            input.as_slice()
        } else {
            field::<32>(&input, 0)?
        };
        let label_info = [b"backup 1 random ".as_slice(), label.as_bytes()];
        let mut standard = [0; 16];
        hkdf::expand(&draw32, &label_info, &mut standard)?;
        assert!(standard_prefixes.insert(standard, kind).is_none());
        let random = draw_for_test(kind, input)?;
        let current = random.as_slice();
        assert_ne!(current, input);
        assert!(prefixes.insert(label, current.to_vec()).is_none());
    }
    for label in ["session", "export"] {
        let material = prefixes.remove(label).ok_or("session material")?;
        let (public, secret) = material.split_at(16);
        prefixes.insert(
            if label == "session" {
                "session ident"
            } else {
                "export ident"
            },
            public.to_vec(),
        );
        prefixes.insert(
            if label == "session" {
                "session key"
            } else {
                "export key"
            },
            secret.to_vec(),
        );
    }
    for (i, value) in prefixes.values().enumerate() {
        for other in prefixes.values().skip(i + 1) {
            let length = value.len().min(other.len());
            assert_ne!(value.get(..length), other.get(..length));
        }
    }
    Ok(())
}

#[test]
fn key_tree() -> TestResult {
    let inputs = get(vectors()?, "inputs")?;
    let root = root("founder")?;
    check("founder.ed_seed", root.founder_ed_seed()?.bytes())?;
    check("founder.pq_seed", root.founder_pq_seed()?.bytes())?;
    let shared = root.shared()?;
    check("shared", shared.bytes())?;
    check("wrap_psk", shared.wrap_secret()?.bytes())?;
    check("chunker", shared.chunker_key()?.bytes())?;
    check("content_id", shared.content_id_key()?.bytes())?;
    check("chunk_id", shared.chunk_id_key()?.bytes())?;
    let second_salt = draw_for_test(Kind::TermSalt, &bin(inputs, "draw.2")?)?;
    check("term.2.salt", &second_salt)?;
    for (term_number, salt, epochs) in [
        (1, salt()?, [1, 2].as_slice()),
        (2, TermSalt::parse(&second_salt)?, [3].as_slice()),
    ] {
        let owner = root.owner(term(term_number)?, &salt)?;
        let stem = format!("term.{term_number}");
        check(&format!("{stem}.owner"), owner.bytes())?;
        check(&format!("{stem}.ed_seed"), owner.writer_ed_seed()?.bytes())?;
        check(&format!("{stem}.pq_seed"), owner.writer_pq_seed()?.bytes())?;
        check(&format!("{stem}.tag_key"), owner.head_key()?.bytes())?;
        for &epoch in epochs {
            let sub = format!("{stem}.epoch.{epoch}");
            let epoch = Epoch::new(epoch)?;
            let browse = owner.browse_key(epoch)?;
            check(&format!("{sub}.browse"), browse.bytes())?;
            check(&format!("{sub}.content"), owner.content_key(epoch)?.bytes())?;
            check(
                &format!("{sub}.commit_key"),
                browse.commitment_key()?.bytes(),
            )?;
        }
    }
    let fork = root.owner(term(2)?, &TermSalt::parse(&[0x46; 32])?)?;
    check("fork.owner", fork.bytes())?;
    check("fork.ed", fork.writer_ed_seed()?.bytes())?;
    check("fork.pq", fork.writer_pq_seed()?.bytes())?;
    check("fork.tag", fork.head_key()?.bytes())?;
    let owner = root.owner(term(1)?, &salt()?)?;
    let browse = owner.browse_key(Epoch::new(2)?)?;
    let content = owner.content_key(Epoch::new(2)?)?;
    let destination = DestinationId::parse(&expected("random.destination id")?)?;
    let salt = ManifestSalt::parse(&expected("random.manifest salt")?)?;
    let generation = Generation::new(5)?;
    check(
        "manifest.names_key",
        browse
            .manifest_key(&destination, generation, &salt)?
            .expose_secret(),
    )?;
    check(
        "manifest.content_key",
        content
            .manifest_key(&destination, generation, &salt)?
            .expose_secret(),
    )?;
    let session = SessionKey::from_bytes(bytes(&expected("session.key")?)?);
    let pack = session.pack_key(&KeyIdent::parse(&expected("random.pack key id")?)?)?;
    check("pack.key", pack.bytes())?;
    for (seq, codec) in [(0, Codec::Raw), (1, Codec::Zstd)] {
        let name = format!("chunk.{seq}.id");
        let chunk = shared
            .chunk_id_key()?
            .identify(&bin(source(&name)?, "data")?);
        check(&name, chunk.as_bytes())?;
        let key = pack.chunk_seal_key(seq, &chunk, codec)?;
        check(&format!("chunk.{seq}.seal_key"), key.expose_secret())?;
    }
    check_content_id(&shared.content_id_key()?)?;
    let gear = shared.chunker_key()?.gear_words();
    let gear = gear.words();
    let wanted = target("gear.words")?.as_array().ok_or("gear words")?;
    assert_eq!(gear.len(), wanted.len());
    assert!(
        gear.iter()
            .zip(wanted)
            .all(|(&word, expected)| Some(word) == expected.as_u64())
    );
    let gear_bytes: Vec<_> = gear.iter().flat_map(|word| word.to_le_bytes()).collect();
    check("gear.table", &gear_bytes)?;
    let gear_seed = blake3::derive_key("backup gear table v1", shared.chunker_key()?.bytes());
    check("gear.seed", &gear_seed)?;
    let image = bin(source("image.commitment")?, "data")?;
    let names = blake3::Hash::from_bytes(*field(&image, 22)?);
    let content = blake3::Hash::from_bytes(*field(&image, 54)?);
    check(
        "image.commitment",
        browse
            .commitment_key()?
            .commit(generation, &names, &content)
            .as_bytes(),
    )?;
    Ok(())
}

#[test]
fn remaining_tree_anchors_and_extent() -> TestResult {
    assert_eq!(group("expand", 48)?.len(), 48);
    assert_eq!(group("slice", 4)?.len(), 4);
    assert_eq!(group("keyed_hash", 15)?.len(), 15);
    assert_eq!(group("xwing_public", 3)?.len(), 3);
    for name in group("slice", 4)? {
        let input = source(name)?;
        let value = expected(txt(input, "fixture")?)?;
        let start = usize::try_from(number(input, "start")?)?;
        let end = usize::try_from(number(input, "end")?)?;
        check(name, value.get(start..end).ok_or("slice range")?)?;
    }
    let p = source("published.hkdf")?;
    let prk = hkdf::extract(&bin(p, "salt")?, &[&bin(p, "ikm")?])?;
    let exp = target("published.hkdf")?;
    assert_eq!(prk.as_ref(), bin(exp, "prk")?);
    let mut output = vec![0; usize::try_from(number(p, "length")?)?];
    hkdf::expand(prk.as_ref(), &[&bin(p, "info")?], &mut output)?;
    assert_eq!(output, bin(exp, "okm")?);
    check(
        "published.blake3",
        blake3::hash(&bin(source("published.blake3")?, "data")?).as_bytes(),
    )?;
    assert!(Term::new(0).is_err() && Epoch::new(0).is_err() && Generation::new(0).is_err());
    assert!(Term::new(u32::MAX)?.next().is_err() && Epoch::new(u32::MAX)?.next().is_err());
    assert!(Generation::new(1 << 62)?.next().is_err());
    assert_eq!(Term::new(1)?.next()?.get(), 2);
    assert_eq!(Epoch::new(1)?.next()?.get(), 2);
    assert_eq!(Generation::new(1)?.next()?.get(), 2);
    assert!(draw_for_test(Kind::Encapsulation, &[0; 32]).is_err());
    assert_eq!(random::term_salt()?.as_bytes().len(), 32);
    assert_eq!(random::destination_id()?.as_bytes().len(), 16);
    assert_eq!(random::manifest_salt()?.as_bytes().len(), 32);
    assert_eq!(random::pack_salt()?.as_bytes().len(), 16);
    assert_eq!(random::pack_padding()?.as_bytes().len(), 32);
    assert_eq!(random::canary()?.as_bytes().len(), 16);
    assert_eq!(random::pack_key_id()?.as_bytes().len(), 16);
    let piece = random::piece_key()?;
    let parsed = random::PieceKey::parse(piece.expose_secret())?;
    assert!(bool::from(
        parsed.expose_secret().ct_eq(piece.expose_secret())
    ));
    assert_eq!(random::PieceKey::parse(&[0; 31]).err(), Some(Error::Length));
    assert_eq!(
        Words::generate()?.to_text()?.expose().split(' ').count(),
        24
    );
    let sample = ContentIdKey::from_bytes(&[0; 32]);
    assert_ne!(sample.identify(b"a"), sample.identify(b"b"));
    Ok(())
}

fn binding(role: Role) -> TestResult<SlotBinding> {
    Ok(SlotBinding {
        backup: id()?,
        role,
        term: term(1)?,
        salt: salt()?,
        epoch: Epoch::new(2)?,
    })
}

#[test]
fn xwing_and_hpke_vectors() -> TestResult {
    assert_eq!(group("wrap", 7)?.len(), group("hpke", 7)?.len());
    for name in group("xwing_encap", 7)? {
        let input = source(name)?;
        let seed = seed(txt(input, "seed")?)?;
        let public = seed.public_key()?;
        let (enc, secret) = public.encapsulate_with_coins(bytes(&bin(input, "coins")?)?)?;
        let expected = target(name)?;
        assert_eq!(enc.as_bytes(), bin(expected, "enc")?, "{name}");
        assert_eq!(
            secret.bytes().as_slice(),
            bin(expected, "shared_secret")?,
            "{name}"
        );
        assert!(secret.matches(&seed.decapsulate(&enc)?), "{name}");
    }
    for name in group("hpke", 7)? {
        let input = source(name)?;
        let info = bin(input, "info")?;
        let shared = bin(target(txt(input, "secret")?)?, "shared_secret")?;
        let psk_id = bin(input, "psk_id")?;
        let psk = bin(input, "psk").or_else(|_| expected(txt(input, "psk")?))?;
        let keys = schedule(
            b"HPKE\x64\x7a\x00\x01\x00\x03",
            &shared,
            &info,
            u8::from(!psk.is_empty()),
            &psk,
            &psk_id,
        )?;
        assert_eq!(keys.key.as_ref(), bin(target(name)?, "key")?, "{name}");
        assert_eq!(keys.nonce.as_ref(), bin(target(name)?, "nonce")?, "{name}");
        assert_eq!(
            keys.context.as_ref(),
            bin(target(name)?, "schedule_context")?,
            "{name}"
        );
        assert_eq!(
            keys.secret.as_ref(),
            bin(target(name)?, "secret")?,
            "{name}"
        );
        assert_eq!(
            keys.exporter_secret.as_ref(),
            bin(target(name)?, "exporter_secret")?,
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn deterministic_wrap_bytes() -> TestResult {
    let backup = id()?;
    let psk = WrapSecret::from_bytes(bytes(&expected("wrap_psk")?)?);
    let founder = root("founder")?;
    let owner = founder.owner(term(1)?, &salt()?)?;
    let shared_key = founder.shared()?;
    for name in group("wrap", 7)? {
        let input = source(name)?;
        let kem = source(txt(input, "kem")?)?;
        let hpke = source(txt(input, "hpke")?)?;
        let seed = seed(txt(input, "seed")?)?;
        let coins = bin(kem, "coins")?;
        let shared = seed.public_key()?.encapsulate_with_coins(bytes(&coins)?)?;
        let info = bin(hpke, "info")?;
        let plain = bin(input, "plain")?;
        if name.starts_with("slot.") {
            let encoded = match name {
                "slot.coowner" | "slot.reader" => {
                    let binding = binding(if name == "slot.reader" {
                        Role::Reader
                    } else {
                        Role::CoOwner
                    })?;
                    let encoded = binding.plaintext(&owner, &shared_key)?;
                    assert_eq!(encoded.as_ref(), plain, "{name}");
                    assert_eq!(binding.info(), info, "{name}");
                    encoded
                }
                _ => zeroize::Zeroizing::new(*bytes(&plain)?),
            };
            check(
                name,
                &seal::<1241, 105>(shared, Mode::Base, &info, &encoded)?,
            )?;
        } else {
            let mode = if name == "export.key_wrap" {
                Mode::Base
            } else {
                Mode::Psk(&psk, &backup)
            };
            check(
                name,
                &seal::<1168, 32>(shared, mode, &info, bytes(&plain)?)?,
            )?;
        }
    }
    Ok(())
}

#[test]
fn typed_wrap_vectors() -> TestResult {
    let backup = id()?;
    let session = SessionIdent::parse(&expected("session.ident")?)?;
    let export = ExportId::parse(&expected("export.ident")?)?;
    let psk = WrapSecret::from_bytes(bytes(&expected("wrap_psk")?)?);
    for name in group("wrap", 7)? {
        let input = source(name)?;
        let seed = seed(txt(input, "seed")?)?;
        let plain = bin(input, "plain")?;
        let wire = expected(name)?;
        if name == "export.key_wrap" {
            let opened = ExportWrap::parse(&wire)?.open_with_seed(&seed, &backup, &export)?;
            assert!(opened.id() == &export);
            assert_eq!(opened.expose_secret(), plain);
        } else if name.starts_with("session.wrap.") {
            let opened =
                SessionWrap::parse(&wire)?.open_with_seed(&seed, &backup, &session, &psk)?;
            assert!(opened.ident() == &session);
            assert_eq!(opened.key().bytes().as_slice(), plain);
        } else {
            let role = if name == "slot.reader" {
                Role::Reader
            } else {
                Role::CoOwner
            };
            let opened = Slot::parse(&wire)?.open_with_seed(&seed, &binding(role)?);
            match name {
                "slot.nonzero_reserved" => assert_eq!(opened.err(), Some(Error::SlotReserved)),
                "slot.coowner" => {
                    let SlotKeys::CoOwner { shared, owner } = opened? else {
                        return Err("wrong slot role".into());
                    };
                    assert_eq!(owner.bytes(), field::<32>(&plain, 9)?);
                    assert_eq!(shared.bytes(), field::<32>(&plain, 41)?);
                }
                _ => {
                    let SlotKeys::Reader {
                        shared,
                        browse,
                        content,
                    } = opened?
                    else {
                        return Err("wrong slot role".into());
                    };
                    assert_eq!(shared.bytes(), field::<32>(&plain, 9)?);
                    assert_eq!(browse.bytes(), field::<32>(&plain, 41)?);
                    assert_eq!(content.bytes(), field::<32>(&plain, 73)?);
                }
            }
        }
    }
    for name in group("wrap_refusal", 8)? {
        let input = source(name)?;
        let reference = txt(input, "fixture")?;
        let seed = seed(txt(source(reference)?, "seed")?)?;
        let mut wire = expected(reference)?;
        let offset = get(input, "offset")?.as_i64().ok_or("mutation offset")?;
        let position = if offset < 0 {
            wire.len()
                .checked_sub(usize::try_from(offset.unsigned_abs())?)
                .ok_or("mutation range")?
        } else {
            usize::try_from(offset)?
        };
        *wire.get_mut(position).ok_or("mutation range")? ^= u8::try_from(number(input, "xor")?)?;
        let result = if reference.starts_with("slot.") {
            Slot::parse(&wire)?
                .open_with_seed(&seed, &binding(Role::Reader)?)
                .err()
        } else {
            SessionWrap::parse(&wire)?
                .open_with_seed(&seed, &backup, &session, &psk)
                .err()
        };
        assert_eq!(result, Some(Error::Authentication), "{name}");
    }
    assert_eq!(
        txt(source("slot.refuse_reserved")?, "fixture")?,
        "slot.nonzero_reserved"
    );
    let zero = SharedSecret::from_bytes(&[0; 32]);
    assert!(!zero.matches(&SharedSecret::from_bytes(&[1; 32])));
    Ok(())
}

fn known_signature(
    ed: &[u8; 32],
    pq: &[u8; 32],
    rng: &[u8; 32],
    prime: &[u8],
) -> CompositeSignature {
    let label = b"COMPSIG-MLDSA65-Ed25519-SHA512";
    let domain = [0, 30];
    let ed = ed25519_dalek::SigningKey::from_bytes(ed);
    let pq = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(pq.into());
    let sig = pq
        .expanded_key()
        .sign_internal(&[&domain, label, prime], rng.into());
    encode_signature(&sig, ed.sign(prime))
}

#[test]
fn identity_and_signatures() -> TestResult {
    let root = root("founder")?;
    let identity = root.identity()?;
    let key = identity.signing_key();
    check("founder.sig_public", key.as_bytes())?;
    let backup = *identity.backup();
    check("backup_id", backup.as_bytes())?;
    assert_eq!(backup.namespace(), string(target("namespace")?)?);
    for (n, salt) in [
        (1, salt()?),
        (2, TermSalt::parse(&expected("term.2.salt")?)?),
    ] {
        let owner = root.owner(term(n)?, &salt)?;
        let writer = WriterSigningKey::new(&owner)?.public_key();
        check(&format!("term.{n}.public"), writer.as_bytes())?;
    }
    for name in group("certificate", 4)? {
        let input = source(name)?;
        let message_name = txt(input, "message")?;
        let meta = source(message_name)?;
        let message = expected(message_name)?;
        let first = number(meta, "first")?;
        if first == 0 {
            assert!(Generation::new(first).is_err());
        } else {
            let writer = WriterPublicKey::parse(&bin(meta, "writer")?)?;
            let certificate = CertificateMessage::new(
                &backup,
                term(u32::try_from(number(meta, "term")?)?)?,
                &TermSalt::parse(&bin(meta, "salt")?)?,
                Generation::new(first)?,
                &writer,
            );
            assert_eq!(certificate.as_bytes(), message);
            key.verify_certificate(&certificate, &CompositeSignature::parse(&expected(name)?)?)?;
        }
        let prime = composite_input(b"backup 1 term", &message)?;
        check(&format!("{name}.prime"), &prime)?;
        let signature = known_signature(
            bytes(&expected(txt(input, "ed")?)?)?,
            bytes(&expected(txt(input, "pq")?)?)?,
            bytes(&bin(input, "rng")?)?,
            &prime,
        );
        check(name, signature.as_bytes())?;
        verify_for_test(key.as_bytes(), b"backup 1 term", &message, &signature)?;
    }
    for name in group("head", 9)? {
        let input = source(name)?;
        let wire = expected(name)?;
        let prime = composite_input(b"backup 1 head", field::<5551>(&wire, 0)?)?;
        check(&format!("{name}.prime"), &prime)?;
        let signature = known_signature(
            bytes(&expected(txt(input, "ed")?)?)?,
            bytes(&expected(txt(input, "pq")?)?)?,
            bytes(&bin(input, "rng")?)?,
            &prime,
        );
        assert_eq!(signature.as_bytes(), field::<3373>(&wire, 5583)?, "{name}");
        let key = WriterPublicKey::parse(field::<1984>(&wire, 194)?)?;
        let message = HeadMessage::parse(field::<5551>(&wire, 0)?)?;
        key.verify_head(&message, &signature)?;
        let tag =
            crate::format1::tree::HeadKey::from_bytes(bytes(&expected(txt(input, "tag_key")?)?)?);
        check(&format!("{name}.tag"), tag.tag(&message).as_bytes())?;
    }
    assert_eq!(group("composite_input", 13)?.len(), 13);
    assert_eq!(group("certificate_message", 4)?.len(), 4);
    Ok(())
}

#[test]
fn founder_and_coowner_recover_the_same_certified_writer() -> TestResult {
    let founder = FounderRoot::from_words(phrase("founder.words")?)?;
    let coowner = Root::from_words(phrase("coowner.words")?)?;
    let identity = FounderIdentity::parse(
        &id()?,
        &expected("founder.sig_public")?,
        &expected("founder.xwing_public")?,
    )?;
    assert_eq!(
        FounderIdentity::parse(
            identity.backup(),
            identity.signing_key().as_bytes(),
            coowner.recipient_key()?.as_bytes(),
        )
        .err(),
        Some(Error::Binding)
    );
    let head = expected("head.1")?;
    let message = HeadMessage::parse(field::<5551>(&head, 0)?)?;
    let certificate = identity.verify_term(&message)?;
    certificate.verify_head(
        &message,
        &CompositeSignature::parse(field::<3373>(&head, 5583)?)?,
    )?;
    let writer = founder.recover_writer(&certificate)?;
    let unrelated = FounderRoot::from_words(phrase("reader.words")?)?;
    assert_eq!(
        unrelated.recover_writer(&certificate).err(),
        Some(Error::Binding)
    );
    let epoch = Epoch::new(2)?;
    let slot = Slot::parse(&expected("slot.coowner")?)?;
    let Member::CoOwner(from_slot) =
        coowner.open_slot(&slot, &certificate, epoch, Role::CoOwner)?
    else {
        return Err("expected co-owner".into());
    };
    let expected_tag = field::<32>(&head, 5551)?;
    assert_eq!(founder.head_tag(&message)?.as_bytes(), expected_tag);
    assert_eq!(from_slot.head_tag(&message)?.as_bytes(), expected_tag);
    assert_eq!(writer.head_tag(&message)?.as_bytes(), expected_tag);
    let from_file = KeyFile::new(*from_slot, None)?;
    let loaded = KeyFile::parse(from_file.to_text()?)?;
    let signature = loaded.current().sign_head(&message)?;
    certificate.verify_head(&message, &signature)?;
    check_secret_text(
        writer.to_text()?.expose(),
        loaded.current().to_text()?.expose(),
    );
    let binding = binding(Role::CoOwner)?;
    let wrong_owner = unrelated.owner(binding.term, &binding.salt)?;
    let invalid_slot = Slot::seal(
        &coowner.recipient_key()?,
        &binding,
        &wrong_owner,
        &unrelated.shared()?,
    )?;
    assert_eq!(
        coowner
            .open_slot(&invalid_slot, &certificate, epoch, Role::CoOwner)
            .err(),
        Some(Error::Binding)
    );
    Ok(())
}

#[test]
fn writer_and_reader_manifest_paths() -> TestResult {
    let founder = FounderRoot::from_words(phrase("founder.words")?)?;
    let reader = Root::from_words(phrase("reader.words")?)?;
    let writer = founder.issue_writer(term(1)?, salt()?, Generation::new(1)?)?;
    let recipient = reader.recipient_key()?;
    let epoch = Epoch::new(2)?;
    let slot = writer.seal_slot(&recipient, Role::Reader, epoch)?;
    let Member::Reader(access) =
        reader.open_slot(&slot, writer.certificate(), epoch, Role::Reader)?
    else {
        return Err("expected reader".into());
    };
    let frozen = Slot::parse(&expected("slot.reader")?)?;
    let Member::Reader(frozen_access) =
        reader.open_slot(&frozen, writer.certificate(), epoch, Role::Reader)?
    else {
        return Err("expected reader".into());
    };
    let stale = epoch.next()?;
    assert_eq!(
        reader
            .open_slot(&slot, writer.certificate(), stale, Role::Reader)
            .err(),
        Some(Error::Authentication)
    );
    let browse = writer.browse_credential(epoch)?;
    browse.check_binding(writer.backup(), writer.term(), epoch)?;
    check_secret_text(
        browse.to_text()?.expose(),
        string(target("string.browse")?)?,
    );
    let rotated = writer.browse_credential(stale)?;
    assert_eq!(
        rotated
            .check_binding(writer.backup(), writer.term(), epoch)
            .err(),
        Some(Error::Binding)
    );
    let destination = DestinationId::parse(&expected("random.destination id")?)?;
    let salt = ManifestSalt::parse(&expected("random.manifest salt")?)?;
    let generation = Generation::new(5)?;
    let founder_access = founder.read_epoch(writer.term(), writer.certificate().salt(), epoch)?;
    for reader_access in [&access, &frozen_access, &founder_access] {
        let (names, content) = reader_access.manifest_keys(&destination, generation, &salt)?;
        check("manifest.names_key", names.expose_secret())?;
        check("manifest.content_key", content.expose_secret())?;
        check_secret_text(
            reader_access.browse().to_text()?.expose(),
            browse.to_text()?.expose(),
        );
    }
    let shared = access.backup_keys();
    check_content_id(&shared.content_id_key()?)?;
    let chunk = bin(source("chunk.0.id")?, "data")?;
    check(
        "chunk.0.id",
        shared.chunk_id_key()?.identify(&chunk).as_bytes(),
    )?;
    let table: Vec<_> = shared
        .gear_table()?
        .words()
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    check("gear.table", &table)?;
    let image = bin(source("image.commitment")?, "data")?;
    let names = blake3::Hash::from_bytes(*field(&image, 22)?);
    let content = blake3::Hash::from_bytes(*field(&image, 54)?);
    check(
        "image.commitment",
        browse.commit(generation, &names, &content)?.as_bytes(),
    )?;
    let (names, content) = writer.manifest_keys(epoch, &destination, generation, &salt)?;
    check("manifest.names_key", names.expose_secret())?;
    check("manifest.content_key", content.expose_secret())?;
    Ok(())
}

#[test]
fn session_rewrap_and_export_with_phrase_backed_access() -> TestResult {
    let founder = FounderRoot::from_words(phrase("founder.words")?)?;
    let reader = Root::from_words(phrase("reader.words")?)?;
    let recipient = reader.recipient_key()?;
    let writer = founder.issue_writer(term(1)?, salt()?, Generation::new(1)?)?;
    let slot = Slot::parse(&expected("slot.reader")?)?;
    let Member::Reader(access) =
        reader.open_slot(&slot, writer.certificate(), Epoch::new(2)?, Role::Reader)?
    else {
        return Err("expected reader".into());
    };
    let session = writer.new_session()?;
    let ident = session.ident();
    let wrap = writer.seal_session(writer.certificate().identity().recipient_key(), &session)?;
    let rewrapped = founder.rewrap_session(&recipient, ident, &wrap)?;
    let from_founder = access
        .backup_keys()
        .open_session(&reader, ident, &rewrapped)?;
    let rewrapped = writer.rewrap_session(founder.as_recipient(), &recipient, ident, &wrap)?;
    let from_writer = access
        .backup_keys()
        .open_session(&reader, ident, &rewrapped)?;
    let pack = KeyIdent::parse(&expected("random.pack key id")?)?;
    for opened in [from_founder, from_writer] {
        assert!(bool::from(
            opened
                .pack_key(&pack)?
                .bytes()
                .ct_eq(session.pack_key(&pack)?.bytes())
        ));
    }
    let frozen_ident = SessionIdent::parse(&expected("session.ident")?)?;
    let frozen_wrap = SessionWrap::parse(&expected("session.wrap.reader")?)?;
    let frozen_session = access
        .backup_keys()
        .open_session(&reader, &frozen_ident, &frozen_wrap)?;
    check("pack.key", frozen_session.pack_key(&pack)?.bytes())?;
    let export = new_export(*writer.backup())?;
    let wrap = ExportWrap::seal(&recipient, &export)?;
    let opened = wrap.open(&reader, writer.backup(), export.id())?;
    let scratch = tempfile::tempdir()?;
    let plain = b"phrase-backed export";
    let length = StreamLength::from_plain(plain.len() as u64)?;
    let mut wire = Vec::new();
    export.seal_stream(plain.as_slice(), &mut wire, length)?;
    assert_eq!(
        collect(opened.open_stream(wire.as_slice(), length, scratch.path())?)?,
        plain
    );
    Ok(())
}

#[test]
fn text_vectors() -> TestResult {
    let recipient = RecipientKey::from_recipient_text(string(target("string.recipient")?)?)?;
    assert_eq!(
        recipient.to_recipient_text()?,
        string(target("string.recipient")?)?
    );
    check("fingerprint.reader", recipient.fingerprint().as_bytes())?;
    assert_eq!(
        recipient.fingerprint().to_string(),
        "7e34-a72f-770f-cb33-e432-d90e-47bf-246e"
    );
    let reference = BackupId::from_reference_text(string(target("string.ref")?)?)?;
    assert_eq!(
        reference.to_reference_text()?,
        string(target("string.ref")?)?
    );
    let browse = BrowseCredential::parse(SecretText::new(
        string(target("string.browse")?)?.to_owned(),
    ))?;
    check_secret_text(
        browse.to_text()?.expose(),
        string(target("string.browse")?)?,
    );
    assert_eq!(
        browse
            .check_binding(&reference, term(2)?, Epoch::new(2)?)
            .err(),
        Some(Error::Binding)
    );
    let writer_text = string(target("string.writer")?)?;
    let writer = WriterCredential::parse(SecretText::new(writer_text.to_owned()))?;
    assert!(writer.backup().matches(&reference));
    check_secret_text(writer.to_text()?.expose(), writer_text);
    let key_file = string(target("local.key_file")?)?;
    let parsed = KeyFile::parse(SecretText::new(key_file.to_owned()))?;
    assert_eq!(parsed.current().term().get(), 2);
    assert_eq!(parsed.previous().ok_or("earlier term")?.term().get(), 1);
    check_secret_text(parsed.to_text()?.expose(), key_file);
    let trimmed = txt(source("local.key_file_trimmed")?, "text")?;
    check_secret_text(
        KeyFile::parse(SecretText::new(trimmed.to_owned()))?
            .to_text()?
            .expose(),
        key_file,
    );
    for name in group("key_file_refusal", 6)? {
        assert!(
            KeyFile::parse(SecretText::new(txt(source(name)?, "text")?.to_owned())).is_err(),
            "{name}"
        );
    }
    for name in group("code", 5)? {
        let input = source(name)?;
        let text = string(target(name)?)?;
        let value = CatalogCode::parse(input.get("text").and_then(Value::as_str).unwrap_or(text))?;
        assert_eq!(value.generation.get(), number(input, "generation")?);
        assert_eq!(value.commitment(), bin(input, "commitment")?);
        assert_eq!(value.to_text()?, text);
    }
    Ok(())
}

fn reference_mutation(input: &Value, name: &str) -> TestResult<String> {
    let reference = txt(input, "fixture")?;
    let text = string(target(reference)?)?;
    let (body, last) = text.split_at(text.len() - 1);
    Ok(match name {
        "string.ref_length" => {
            let drop = usize::try_from(number(input, "drop")?)?;
            text.get(..text.len().checked_sub(drop).ok_or("reference extent")?)
                .ok_or("reference extent")?
                .to_owned()
        }
        "string.ref_case" if super::flag(input, "upper")? => text.to_ascii_uppercase(),
        "string.ref_alphabet" => format!("{body}{}", txt(input, "replace_last")?),
        "string.ref_pad_bits" if super::flag(input, "noncanonical")? => {
            let alphabet = "abcdefghijklmnopqrstuvwxyz234567";
            let index = alphabet.find(last).ok_or("base32 character")?;
            let mutated = alphabet
                .as_bytes()
                .get(index ^ 1)
                .ok_or("base32 character")?;
            format!("{body}{}", char::from(*mutated))
        }
        "string.ref_checksum" => {
            let prefix = txt(source(reference)?, "prefix")?;
            let encoded = text.strip_prefix(prefix).ok_or("reference prefix")?;
            let mut raw = [0; 37];
            crate::format1::text::base32_decode(encoded.as_bytes(), &mut raw)?;
            *raw.last_mut().ok_or("reference checksum")? ^=
                u8::try_from(number(input, "checksum_xor")?)?;
            let mut rebuilt = prefix.to_owned();
            crate::format1::text::base32_encode(raw.into_iter(), |ch| rebuilt.push(ch))?;
            rebuilt
        }
        _ => return Err(format!("unexpected input for {name}").into()),
    })
}

#[test]
fn text_refusal_vectors() -> TestResult {
    for name in group("text_refusal", 15)? {
        let input = source(name)?;
        let (text, prefix) = if let Some(bad) = input.get("text").and_then(Value::as_str) {
            (bad.to_owned(), txt(input, "prefix")?)
        } else {
            (
                reference_mutation(input, name)?,
                txt(source(txt(input, "fixture")?)?, "prefix")?,
            )
        };
        let error = match prefix {
            "backup-browse-1" => BrowseCredential::parse(SecretText::new(text.clone())).err(),
            "backup-writer-1" => WriterCredential::parse(SecretText::new(text.clone())).err(),
            "backup-ref-1" => BackupId::from_reference_text(&text).err(),
            "backup-recipient-1" => RecipientKey::from_recipient_text(&text).err(),
            _ => return Err("unexpected text prefix".into()),
        }
        .ok_or_else(|| format!("accepted {name}"))?;
        let expected = match txt(target(name)?, "refuse")? {
            "X25519" | "ML-KEM" => Error::PublicKey,
            "format" | "suite" => Error::Suite,
            "browse epoch" => Error::Number,
            "certificate" => Error::Signature,
            "prefix" => Error::Prefix,
            "length" => Error::Length,
            "checksum" => Error::Checksum,
            "base32" => Error::Base32,
            _ => return Err("unexpected refusal checkpoint".into()),
        };
        assert_eq!(error, expected, "{name}");
        assert!(!format!("{error} {error:?}").contains(&text));
    }
    let reference = string(target("string.ref")?)?;
    assert_eq!(
        BackupId::from_reference_text(&format!("{reference}a")).err(),
        Some(Error::Length)
    );
    let writer_text = string(target("string.writer")?)?;
    assert_eq!(
        format!("{:?}", SecretText::new(writer_text.to_owned())),
        "SecretText([redacted])"
    );
    Ok(())
}

#[test]
fn catalog_code_and_browse_refusals() -> TestResult {
    for name in group("code_refusal", 3)? {
        let input = source(name)?;
        let baseline = string(target(txt(input, "fixture")?)?)?;
        let text = if let Some(generation) = input.get("generation") {
            let generation = generation
                .as_str()
                .map_or_else(|| generation.to_string(), ToOwned::to_owned);
            baseline.replacen("-5-", &format!("-{generation}-"), 1)
        } else {
            let (prefix, _) = baseline.split_at(baseline.len() - 1);
            format!("{prefix}{}", txt(input, "replace_last")?)
        };
        let error = match txt(target(name)?, "refuse")? {
            "code generation" => Error::Number,
            "code checksum" => Error::Checksum,
            _ => return Err("unexpected code refusal checkpoint".into()),
        };
        assert_eq!(CatalogCode::parse(&text).err(), Some(error), "{name}");
    }
    let input = source("string.browse_stale")?;
    let browse = BrowseCredential::parse(SecretText::new(
        string(target(txt(input, "fixture")?)?)?.to_owned(),
    ))?;
    let term = Term::new(u32::try_from(number(input, "target_term")?)?)?;
    let epoch = Epoch::new(u32::try_from(number(input, "target_epoch")?)?)?;
    assert_eq!(
        browse.check_binding(browse.backup(), term, epoch).err(),
        Some(Error::Binding)
    );
    Ok(())
}

fn check_secret_text(actual: &str, expected: &str) {
    assert!(bool::from(actual.as_bytes().ct_eq(expected.as_bytes())));
}

#[test]
fn fixture_inventory() -> TestResult {
    assert_eq!(number(vectors()?, "format")?, 1);
    assert_eq!(values()?.len(), 261);
    for (kind, count) in [
        ("browse_refusal", 1),
        ("certificate", 4),
        ("certificate_message", 4),
        ("chunk", 2),
        ("chunk_boundary", 6),
        ("chunk_refusal", 2),
        ("code", 5),
        ("code_refusal", 3),
        ("composite_input", 13),
        ("composite_public", 3),
        ("derive_hash", 2),
        ("ed_anchor", 1),
        ("export", 1),
        ("export_extent", 2),
        ("export_output_refusal", 1),
        ("expand", 48),
        ("extract", 3),
        ("fingerprint", 1),
        ("frame", 4),
        ("frame_refusal", 4),
        ("gear_words", 1),
        ("hash", 1),
        ("hash_xof", 1),
        ("head", 9),
        ("hkdf_anchor", 1),
        ("hpke", 7),
        ("key_file", 1),
        ("key_file_refusal", 6),
        ("key_file_trimmed", 1),
        ("keyed_hash", 15),
        ("keystream", 2),
        ("kind_separation", 1),
        ("mnemonic", 4),
        ("mnemonic_input", 1),
        ("mnemonic_refusal", 3),
        ("namespace", 1),
        ("manifest", 1),
        ("manifest_refusal", 2),
        ("map", 2),
        ("nonce", 1),
        ("pack", 1),
        ("pack_refusal", 1),
        ("padme", 22),
        ("piece", 2),
        ("piece_refusal", 3),
        ("published_aead", 1),
        ("published_bip39", 1),
        ("published_hpke", 1),
        ("published_hpke_base", 1),
        ("published_xwing", 1),
        ("seed", 3),
        ("sealed_piece_refusal", 2),
        ("sqlite", 2),
        ("slice", 4),
        ("slot_refusal", 1),
        ("text", 4),
        ("text_refusal", 15),
        ("wrap", 7),
        ("wrap_refusal", 8),
        ("xwing_encap", 7),
        ("xwing_public", 3),
    ] {
        group(kind, count)?;
    }
    let published = super::published()?.as_object().ok_or("published groups")?;
    assert_eq!(published.len(), 7);
    for name in [
        "acvp",
        "bip39",
        "blake3",
        "composite",
        "hpke_pq",
        "hpke_psk",
        "xwing",
    ] {
        assert!(
            !get(super::published()?, name)?
                .as_object()
                .ok_or("published group")?
                .is_empty()
        );
    }
    Ok(())
}
