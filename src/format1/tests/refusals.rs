use std::process::Command;

use subtle::ConstantTimeEq;

use super::{TestResult, bin, get, hex, published, string, target};
use crate::format1::hpke::{
    ExportWrap, Mode, Role, SessionWrap, Slot, SlotBinding, SlotKeys, new_export, new_session, seal,
};
use crate::format1::kem::{Encapsulation, RecipientKey};
use crate::format1::sign::{
    BackupId, CertificateMessage, CertifiedTerm, CompositeSignature, FounderIdentity,
    FounderPublicKey, HeadMessage, WriterSigningKey, verify_for_test,
};
use crate::format1::text::{BrowseCredential, CatalogCode, KeyFile, SecretText, WriterCredential};
use crate::format1::tree::{
    Codec, Epoch, FounderRoot, Generation, KemSeed, Term, TermSalt, WrapSecret,
};
use crate::format1::words::Words;
use crate::format1::{Error, bytes};

fn fixture_role() -> TestResult<(KemSeed, RecipientKey, SlotBinding)> {
    let seed = KemSeed::from_bytes(&[6; 32]);
    let recipient = seed.public_key()?;
    Ok((
        seed,
        recipient,
        SlotBinding {
            backup: BackupId::parse(&[5; 32])?,
            role: Role::Reader,
            term: Term::new(3)?,
            salt: TermSalt::parse(&[9; 32])?,
            epoch: Epoch::new(4)?,
        },
    ))
}

#[test]
fn wrap_round_trips_and_wrong_bindings() -> TestResult {
    let (seed, recipient, binding) = fixture_role()?;
    let wrong_backup = BackupId::parse(&[4; 32])?;
    let wrong_seed = KemSeed::from_bytes(&[1; 32]);
    let psk = WrapSecret::from_bytes(&[21; 32]);
    let wrong_psk = WrapSecret::from_bytes(&[22; 32]);
    let session = new_session(binding.backup, WrapSecret::from_bytes(psk.bytes()))?;
    let ident = session.ident();
    let wrap = SessionWrap::seal_for(&recipient, &session)?;
    let opened = wrap.open_with_seed(&seed, &binding.backup, ident, &psk)?;
    assert!(opened.ident() == ident);
    assert!(bool::from(
        opened.key().bytes().ct_eq(session.key().bytes())
    ));
    assert_eq!(
        wrap.open_with_seed(&wrong_seed, &binding.backup, ident, &psk)
            .err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        wrap.open_with_seed(&seed, &wrong_backup, ident, &psk).err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        wrap.open_with_seed(&seed, &binding.backup, ident, &wrong_psk)
            .err(),
        Some(Error::Authentication)
    );
    let other_session = new_session(binding.backup, WrapSecret::from_bytes(psk.bytes()))?;
    assert_eq!(
        wrap.open_with_seed(&seed, &binding.backup, other_session.ident(), &psk)
            .err(),
        Some(Error::Authentication)
    );
    let export = new_export(binding.backup)?;
    let id = export.id();
    let wrap = ExportWrap::seal(&recipient, &export)?;
    let opened = wrap.open_with_seed(&seed, &binding.backup, id)?;
    assert!(opened.id() == id);
    assert!(bool::from(
        opened.expose_secret().ct_eq(export.expose_secret())
    ));
    let other_export = new_export(binding.backup)?;
    assert_eq!(
        wrap.open_with_seed(&seed, &binding.backup, other_export.id())
            .err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        wrap.open_with_seed(&seed, &wrong_backup, id).err(),
        Some(Error::Authentication)
    );

    Ok(())
}

#[test]
fn slot_round_trips_and_wrong_bindings() -> TestResult {
    let (seed, recipient, binding) = fixture_role()?;
    let wrong_backup = BackupId::parse(&[4; 32])?;
    let root = FounderRoot::from_seed(Words::generate()?.into_seed()?)?;
    let owner = root.owner(binding.term, &binding.salt)?;
    let shared = root.shared()?;
    for wrong_owner in [
        root.owner(binding.term.next()?, &binding.salt)?,
        root.owner(binding.term, &TermSalt::parse(&[7; 32])?)?,
    ] {
        assert_eq!(
            Slot::seal(&recipient, &binding, &wrong_owner, &shared).err(),
            Some(Error::SlotBinding)
        );
    }
    let slot = Slot::seal(&recipient, &binding, &owner, &shared)?;
    let SlotKeys::Reader {
        shared: read_shared,
        browse,
        content,
    } = slot.open_with_seed(&seed, &binding)?
    else {
        return Err("wrong slot type".into());
    };
    assert!(bool::from(read_shared.bytes().ct_eq(shared.bytes())));
    assert!(bool::from(
        browse
            .bytes()
            .ct_eq(owner.browse_key(binding.epoch)?.bytes())
    ));
    assert!(bool::from(
        content
            .bytes()
            .ct_eq(owner.content_key(binding.epoch)?.bytes())
    ));
    for other in [
        SlotBinding {
            backup: wrong_backup,
            ..binding
        },
        SlotBinding {
            role: Role::CoOwner,
            ..binding
        },
        SlotBinding {
            term: Term::new(4)?,
            ..binding
        },
        SlotBinding {
            salt: TermSalt::parse(&[7; 32])?,
            ..binding
        },
        SlotBinding {
            epoch: Epoch::new(3)?,
            ..binding
        },
    ] {
        assert_eq!(
            slot.open_with_seed(&seed, &other).err(),
            Some(Error::Authentication)
        );
    }
    let co_binding = SlotBinding {
        role: Role::CoOwner,
        ..binding
    };
    let co_slot = Slot::seal(&recipient, &co_binding, &owner, &shared)?;
    let SlotKeys::CoOwner {
        owner: read_owner,
        shared: read_shared,
    } = co_slot.open_with_seed(&seed, &co_binding)?
    else {
        return Err("wrong slot type".into());
    };
    assert!(read_owner.matches_binding(co_binding.term, &co_binding.salt));
    assert!(bool::from(read_owner.bytes().ct_eq(owner.bytes())));
    assert!(bool::from(read_shared.bytes().ct_eq(shared.bytes())));
    let mut plain = [0; 105];
    let (header, _) = plain.split_at_mut(9);
    header.copy_from_slice(&[2, 0, 0, 0, 3, 0, 0, 0, 4]);
    for offset in [0, 4, 8] {
        let mut bad = plain;
        *bad.get_mut(offset).ok_or("slot field")? ^= 1;
        let wire = seal::<1241, 105>(recipient.encapsulate()?, Mode::Base, &binding.info(), &bad)?;
        assert_eq!(
            Slot::parse(&wire)?.open_with_seed(&seed, &binding).err(),
            Some(Error::SlotBinding)
        );
    }
    Ok(())
}

#[test]
fn browse_credential_refuses_other_bindings() -> TestResult {
    let wrong_backup = BackupId::parse(&[4; 32])?;
    let browse = BrowseCredential::parse(SecretText::new(
        string(target("string.browse")?)?.to_owned(),
    ))?;
    browse.check_binding(browse.backup(), browse.term(), browse.epoch())?;
    assert_eq!(
        browse
            .check_binding(browse.backup(), browse.term(), Epoch::new(9)?)
            .err(),
        Some(Error::Binding)
    );
    assert_eq!(
        browse
            .check_binding(&wrong_backup, browse.term(), browse.epoch())
            .err(),
        Some(Error::Binding)
    );
    Ok(())
}

#[test]
fn wire_lengths_and_strict_points() -> TestResult {
    let (_, recipient, _) = fixture_role()?;
    let (encapsulation, _) = recipient.encapsulate()?;
    let cases = get(published()?, "composite")?;
    let signature = bin(cases, "s")?;
    let public = bin(cases, "pk")?;
    assert!(RecipientKey::parse(recipient.as_bytes().get(1..).ok_or("recipient extent")?).is_err());
    assert!(Encapsulation::parse(&[encapsulation.as_bytes(), &[0]].concat()).is_err());
    assert!(SessionWrap::parse(&[0; 1167]).is_err());
    assert!(ExportWrap::parse(&[0; 1169]).is_err());
    assert!(Slot::parse(&[0; 1240]).is_err());
    assert!(FounderPublicKey::parse(public.get(1..).ok_or("public length")?).is_err());
    assert!(CompositeSignature::parse(&[signature.as_slice(), &[0]].concat()).is_err());
    assert!(HeadMessage::parse(&[0; 5552]).is_err());
    let mut changed = recipient.as_bytes().to_vec();
    let (ml, _) = changed.split_at_mut(1184);
    let coefficient_3329 = [0x01, 0x0d];
    ml.get_mut(..2)
        .ok_or("first coefficient")?
        .copy_from_slice(&coefficient_3329);
    assert_eq!(RecipientKey::parse(&changed).err(), Some(Error::PublicKey));
    let mut modulus = [255; 32];
    *modulus.first_mut().ok_or("field start")? = 0xed;
    *modulus.last_mut().ok_or("field end")? = 0x7f;
    let mut signed_zero_x = [0; 32];
    *signed_zero_x.first_mut().ok_or("point start")? = 1;
    *signed_zero_x.last_mut().ok_or("point end")? = 0x80;
    let mut identity = [0; 32];
    *identity.first_mut().ok_or("point start")? = 1;
    for point in [modulus, signed_zero_x, identity, [0; 32]] {
        let (ml_public, _) = public.split_at(1952);
        let (before_r, after_r) = signature.split_at(3309);
        let (_, s) = after_r.split_at(32);
        assert_eq!(
            FounderPublicKey::parse(&[ml_public, &point].concat()).err(),
            Some(Error::PublicKey)
        );
        assert_eq!(
            CompositeSignature::parse(&[before_r, &point, s].concat()).err(),
            Some(Error::Signature)
        );
    }
    let (ml, _) = recipient.as_bytes().split_at(1184);
    assert_eq!(
        RecipientKey::parse(&[ml, &modulus].concat()).err(),
        Some(Error::PublicKey)
    );
    assert_eq!(
        RecipientKey::parse(&[ml, &identity].concat()).err(),
        Some(Error::PublicKey)
    );
    let (before_s, _) = signature.split_at(3341);
    let order = hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")?;
    for s in [order.as_slice(), &[0xff; 32]] {
        assert_eq!(
            CompositeSignature::parse(&[before_s, s].concat()).err(),
            Some(Error::Signature)
        );
    }
    let public = FounderPublicKey::parse(&public)?;
    let key = crate::format1::sign::SigningKeys::new(&[5; 32], &[7; 32]);
    let message = b"new message";
    let signed = key.sign(b"context", message)?;
    assert_eq!(
        verify_for_test(public.as_bytes(), b"context", message, &signed).err(),
        Some(Error::Signature)
    );
    assert_eq!(
        verify_for_test(&key.public_bytes(), &[0; 256], message, &signed).err(),
        Some(Error::Context)
    );
    verify_for_test(&key.public_bytes(), b"context", message, &signed)?;
    for offset in [0, 3341] {
        let mut changed = signed.as_bytes().to_vec();
        *changed.get_mut(offset).ok_or("signature mutation")? ^= 1;
        if let Ok(parsed) = CompositeSignature::parse(&changed) {
            assert_eq!(
                verify_for_test(&key.public_bytes(), b"context", message, &parsed).err(),
                Some(Error::Signature)
            );
        }
    }
    Ok(())
}

#[test]
fn certificate_binds_term_salt_backup_and_first_generation() -> TestResult {
    let (_, _, base) = fixture_role()?;
    let founder = FounderRoot::from_words(Words::generate()?)?;
    let first = Generation::new(10)?;
    let writer = founder.issue_writer(base.term, base.salt, first)?;
    let certificate = writer.certificate();
    let identity = certificate.identity();
    let founder_public = identity.signing_key();
    let writer_public = certificate.writer_key();
    let id = *identity.backup();
    let signature = certificate.signature();
    let good = CertificateMessage::new(&id, base.term, &base.salt, first, writer_public);
    founder_public.verify_certificate(&good, signature)?;
    let other_recipient = KemSeed::from_bytes(&[7; 32]).public_key()?;
    let other_id = *FounderIdentity::new(founder_public.clone(), other_recipient).backup();
    for bad in [
        CertificateMessage::new(&other_id, base.term, &base.salt, first, writer_public),
        CertificateMessage::new(&id, Term::new(99)?, &base.salt, first, writer_public),
        CertificateMessage::new(
            &id,
            base.term,
            &TermSalt::parse(&[5; 32])?,
            first,
            writer_public,
        ),
        CertificateMessage::new(&id, base.term, &base.salt, first.next()?, writer_public),
    ] {
        assert_eq!(
            founder_public.verify_certificate(&bad, signature).err(),
            Some(Error::Signature)
        );
    }
    let head = head_for_certificate(certificate);
    let message = HeadMessage::parse(&head)?;
    let from_head = identity.verify_term(&message)?;
    let head_signature = writer.sign_head(&message)?;
    from_head.verify_head(&message, &head_signature)?;
    assert!(from_head.verify_head(&message, signature).is_err());
    for offset in [149, 181, 189, 194, 2177] {
        let mut different = head;
        *different.get_mut(offset).ok_or("head term field")? ^= 1;
        let different = HeadMessage::parse(&different)?;
        assert_eq!(writer.sign_head(&different).err(), Some(Error::Binding));
        assert_eq!(
            from_head.verify_head(&different, &head_signature),
            Err(Error::Binding)
        );
    }
    Ok(())
}

fn head_for_certificate(certificate: &CertifiedTerm) -> [u8; 5551] {
    let mut head = [1; 5551];
    let (_, term_and_rest) = head.split_at_mut(146);
    let (term, rest) = term_and_rest.split_at_mut(4);
    let (salt, rest) = rest.split_at_mut(32);
    let (first_generation, rest) = rest.split_at_mut(8);
    let (_, rest) = rest.split_at_mut(4);
    let (writer_key, certificate_signature) = rest.split_at_mut(1984);
    term.copy_from_slice(&certificate.term().get().to_be_bytes());
    salt.copy_from_slice(certificate.salt().as_bytes());
    first_generation.copy_from_slice(&certificate.first_generation().get().to_be_bytes());
    writer_key.copy_from_slice(certificate.writer_key().as_bytes());
    certificate_signature.copy_from_slice(certificate.signature().as_bytes());
    head
}

#[test]
fn heads_with_distinct_signatures_for_the_same_term_are_accepted() -> TestResult {
    let (_, _, base) = fixture_role()?;
    let founder = FounderRoot::from_words(Words::generate()?)?;
    let first = Generation::new(10)?;
    let a = founder.issue_writer(base.term, base.salt, first)?;
    let b = founder.issue_writer(base.term, base.salt, first)?;
    assert_ne!(
        a.certificate().signature().as_bytes(),
        b.certificate().signature().as_bytes()
    );

    let head_a = head_for_certificate(a.certificate());
    let mut head_b = head_for_certificate(b.certificate());
    let message_b = HeadMessage::parse(&head_b)?;
    let admitted = a
        .certificate()
        .identity()
        .verify_term(&HeadMessage::parse(&head_a)?)?;
    admitted.verify_head(&message_b, &b.sign_head(&message_b)?)?;
    assert_eq!(a.sign_head(&message_b).err(), Some(Error::Binding));

    // A valid writer signature cannot vouch for a damaged founder certificate.
    *head_b.get_mut(2178).ok_or("certificate signature")? ^= 1;
    let damaged = HeadMessage::parse(&head_b)?;
    let writer = WriterSigningKey::new(&founder.owner(base.term, &base.salt)?)?;
    assert_eq!(
        admitted.verify_head(&damaged, &writer.sign_head(&damaged)?),
        Err(Error::Signature)
    );
    Ok(())
}

#[test]
fn file_permissions_framing_and_replacement() -> TestResult {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    let temp = tempfile::tempdir()?;
    let path = temp.path().join("key");
    let entry = string(target("local.key_file")?)?;
    let file = KeyFile::parse(SecretText::new(entry.to_owned()))?;
    file.save(&path)?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    let loaded = KeyFile::load(&path)?;
    assert!(bool::from(
        loaded
            .to_text()?
            .expose()
            .as_bytes()
            .ct_eq(entry.as_bytes())
    ));
    let trimmed = super::txt(super::source("local.key_file_trimmed")?, "text")?;
    fs::write(&path, trimmed)?;
    assert!(bool::from(
        KeyFile::load(&path)?
            .to_text()?
            .expose()
            .as_bytes()
            .ct_eq(entry.as_bytes())
    ));
    fs::write(&path, format!("{entry} "))?;
    assert_eq!(KeyFile::load(&path).err(), Some(Error::KeyFile));
    let one = KeyFile::new(file.into_current(), None)?;
    one.save(&path)?;
    assert!(KeyFile::load(&path)?.previous().is_none());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert_eq!(KeyFile::load(&path).err(), Some(Error::KeyFile));
    assert!(KeyFile::load(&temp.path().join("missing")).is_err());
    Ok(())
}

#[test]
fn key_file_refuses_a_certified_earlier_term_of_another_backup() -> TestResult {
    let root = FounderRoot::from_words(Words::generate()?)?;
    let former = root.issue_writer(
        Term::new(1)?,
        TermSalt::parse(&[8; 32])?,
        Generation::new(1)?,
    )?;
    let existing = KeyFile::parse(SecretText::new(
        string(target("local.key_file")?)?.to_owned(),
    ))?;
    assert!(former.term() < existing.current().term());
    assert!(!former.backup().matches(existing.current().backup()));
    assert!(
        WriterCredential::parse(former.to_text()?)?
            .backup()
            .matches(root.identity()?.backup())
    );
    assert_eq!(
        KeyFile::new(existing.into_current(), Some(former)).err(),
        Some(Error::KeyFile)
    );
    Ok(())
}

#[test]
fn key_file_refuses_two_certified_terms_with_different_shared_keys() -> TestResult {
    let file = KeyFile::parse(SecretText::new(
        string(target("local.key_file")?)?.to_owned(),
    ))?;
    let previous = file.previous().ok_or("previous term")?;
    let previous_text = previous.to_text()?;
    let (prefix, encoded) = previous_text.expose().split_at("backup-writer-1".len());
    let mut raw = zeroize::Zeroizing::new(vec![0; encoded.len() * 5 / 8]);
    crate::format1::text::base32_decode(encoded.as_bytes(), &mut raw)?;
    *raw.get_mut(78).ok_or("shared key offset")? ^= 1;
    let payload_len = raw.len() - 4;
    let (payload, checksum) = raw.split_at_mut(payload_len);
    let digest = blake3::Hasher::new()
        .update(prefix.as_bytes())
        .update(payload)
        .finalize();
    checksum.copy_from_slice(digest.as_bytes().split_at(4).0);
    let mut altered = zeroize::Zeroizing::new(prefix.to_owned());
    crate::format1::text::base32_encode(raw.iter().copied(), |ch| altered.push(ch))?;
    let parsed = WriterCredential::parse(SecretText::new(altered.to_string()))?;
    assert!(parsed.backup().matches(file.current().backup()));
    assert!(parsed.term() < file.current().term());
    assert!(!bool::from(
        parsed
            .backup_keys()
            .shared()
            .bytes()
            .ct_eq(file.current().backup_keys().shared().bytes())
    ));
    let session = parsed.new_session()?;
    let recipient = file.current().certificate().identity().recipient_key();
    assert_eq!(
        file.current().seal_session(recipient, &session).err(),
        Some(Error::Binding)
    );
    let foreign = FounderRoot::from_words(Words::generate()?)?;
    let other = foreign.issue_writer(
        Term::new(1)?,
        TermSalt::parse(&[9; 32])?,
        Generation::new(1)?,
    )?;
    assert_eq!(
        other
            .seal_session(recipient, &file.current().new_session()?)
            .err(),
        Some(Error::Binding)
    );
    let lines = SecretText::new(format!(
        "{}\n{}\n",
        file.current().to_text()?.expose(),
        *altered
    ));
    assert_eq!(KeyFile::parse(lines).err(), Some(Error::KeyFile));
    assert_eq!(
        KeyFile::new(file.into_current(), Some(parsed)).err(),
        Some(Error::KeyFile)
    );
    Ok(())
}

#[test]
fn catalog_code_grouping_and_generation_boundaries() -> TestResult {
    let current = string(target("string.catalog")?)?;
    let (prefix, digits) = current.rsplit_once("-5-").ok_or("fixture generation")?;
    let ungrouped = digits.replace('-', "");
    let read = CatalogCode::parse(&format!("{prefix}-5-{ungrouped}"))?;
    assert_eq!(read.to_text()?, current);
    for invalid in [
        format!("{prefix}-5--{digits}"),
        format!("{prefix}-5-{digits}-"),
        format!("{prefix}-5-{}", digits.replacen('-', "--", 1)),
        format!("{prefix}-0-{digits}"),
        format!("{prefix}-+5-{digits}"),
        format!("{prefix}-4611686018427387905-{digits}"),
        format!("{prefix}-5-{}", "a".repeat(105)),
    ] {
        assert!(CatalogCode::parse(&invalid).is_err());
    }
    assert!(CatalogCode::parse("bad-catalog-5-").is_err());
    let generation = Generation::new(1 << 62)?;
    let code = CatalogCode::new(generation, &[0; 32])?.to_text()?;
    assert_eq!(CatalogCode::parse(&code)?.generation, generation);
    Ok(())
}

#[test]
fn backup_build_selects_only_aws_lc_for_tls() -> TestResult {
    let graph = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "tree",
            // Forced colors would hide the mark of a repeated package.
            "--color",
            "never",
            "--locked",
            "--offline",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p} {f}",
        ])
        .output()?;
    assert!(
        graph.status.success(),
        "could not inspect the backup TLS features"
    );
    let stdout = std::str::from_utf8(&graph.stdout)?;
    let mut providers = stdout
        .lines()
        .filter(|line| line.starts_with("rustls v") && !line.ends_with(" (*)"));
    let provider = providers.next().ok_or("rustls provider")?;
    assert!(providers.next().is_none(), "multiple rustls packages");
    assert!(
        !stdout
            .lines()
            .filter_map(|line| line.split_ascii_whitespace().next())
            .any(|package| matches!(package, "native-tls" | "hyper-tls" | "tokio-native-tls"))
    );
    let features = provider
        .split_ascii_whitespace()
        .nth(2)
        .ok_or("rustls features")?;
    assert!(
        features
            .split(',')
            .any(|feature| matches!(feature, "aws-lc-rs" | "aws_lc_rs"))
    );
    assert!(features.split(',').all(|feature| matches!(
        feature,
        "aws-lc-rs" | "aws_lc_rs" | "std" | "tls12" | "logging" | "prefer-post-quantum"
    )));
    assert!(stdout.lines().any(|line| line.starts_with("backup v")));
    Ok(())
}

#[test]
fn wrong_pack_sequence_and_public_extents() -> TestResult {
    let session =
        crate::format1::tree::SessionKey::from_bytes(bytes(&hex(target("session.key")?)?)?);
    let ident = crate::format1::tree::KeyIdent::parse(&[0; 16])?;
    let pack = session.pack_key(&ident)?;
    let id = blake3::hash(b"chunk");
    assert!(pack.chunk_seal_key(1 << 63, &id, Codec::Raw).is_err());
    assert!(pack.chunk_seal_key((1 << 63) - 1, &id, Codec::Raw).is_ok());
    assert!(BackupId::parse(&[0; 31]).is_err());
    assert!(TermSalt::parse(&[0; 33]).is_err());
    Ok(())
}
