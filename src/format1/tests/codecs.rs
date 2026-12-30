use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    TestResult, bin, flag, get, hex, number, source, string, target, txt,
    vectors::{group, phrase},
    wire_vectors::flip,
};
use crate::format1::{
    Error, bytes,
    head::{Authority, HeadDraft, Operation, Publication, SignatureWarning, inspect},
    hpke::{Member, Role, Slot},
    manifest::{Envelope, Manifest, ManifestBinding, ManifestExtent, ManifestMaps},
    marker::{MARKER_LEN, Marker},
    object_name::{ArchiveName, ArchiveObject, HeadName, TermDirectory},
    page_map::{MapKind, PageMap, PageRun, PieceRecord},
    random::PieceKey,
    sign::BackupId,
    text::{BrowseCredential, CatalogCode, SecretText, WriterCredential},
    tree::{DestinationId, Epoch, FounderRoot, Generation, Root, Term, TermSalt},
};

fn wire(name: &str) -> TestResult<Vec<u8>> {
    hex(target(name)?)
}

fn hash(input: &Value, name: &str) -> TestResult<blake3::Hash> {
    Ok(blake3::Hash::from_bytes(*bytes(&bin(input, name)?)?))
}

fn pin() -> TestResult<BackupId> {
    Ok(BackupId::parse(&wire("backup_id")?)?)
}

fn marker() -> TestResult<Marker> {
    Ok(Marker::parse(&wire("marker")?, &pin()?)?)
}

fn writer() -> TestResult<WriterCredential> {
    Ok(WriterCredential::parse(SecretText::new(
        string(target("string.writer")?)?.to_owned(),
    ))?)
}

fn browse() -> TestResult<BrowseCredential> {
    Ok(BrowseCredential::parse(SecretText::new(
        string(target("string.browse")?)?.to_owned(),
    ))?)
}

fn names() -> TestResult<PageMap> {
    Ok(PageMap::decode(&wire("map.names")?, MapKind::Names)?)
}

fn content() -> TestResult<PageMap> {
    Ok(PageMap::decode(&wire("map.content")?, MapKind::Content)?)
}

fn mutation(case: &Value) -> TestResult<Vec<u8>> {
    let mut input = wire(txt(case, "fixture")?)?;
    if let Some(drop) = case.get("drop").and_then(Value::as_u64) {
        input.truncate(
            input
                .len()
                .checked_sub(usize::try_from(drop)?)
                .ok_or("short fixture")?,
        );
    } else if let Some(append) = case.get("append") {
        input.extend(hex(append)?);
    } else {
        flip(&mut input, case)?;
    }
    Ok(input)
}

fn rejects<T, E: std::fmt::Display>(result: Result<T, E>, reason: &str) -> TestResult {
    assert_eq!(
        result
            .err()
            .ok_or_else(|| format!("expected refusal for {reason}"))?
            .to_string(),
        reason
    );
    Ok(())
}

#[test]
fn marker_vectors() -> TestResult {
    let pin = pin()?;
    let wire = wire("marker")?;
    assert_eq!(wire.len(), MARKER_LEN);
    let parsed = Marker::parse(&wire, &pin)?;
    assert_eq!(parsed.encode().as_slice(), wire);
    assert_eq!(pin.namespace(), txt(source("marker")?, "namespace")?);
    let founder = FounderRoot::from_words(phrase("founder.words")?)?;
    let built = Marker::new(*parsed.destination(), founder.identity()?);
    assert_eq!(built.encode().as_slice(), wire);
    for (suffix, expected) in [
        (
            "bad_format",
            Error::Wire("The destination marker format is unsupported."),
        ),
        ("bad_magic", Error::Wire("invalid destination marker magic")),
        ("bad_pinned_key", Error::Binding),
        (
            "bad_suite",
            Error::Wire("The destination marker suite is unsupported."),
        ),
        ("short", Error::Length),
    ] {
        let name = format!("marker.{suffix}");
        let input = mutation(source(&name)?)?;
        assert_eq!(Marker::parse(&input, &pin).err(), Some(expected), "{name}");
    }
    let mut wrong_pin = *bytes::<32>(pin.as_bytes())?;
    *wrong_pin.last_mut().ok_or("pin extent")? ^= 1;
    assert_eq!(
        Marker::parse(&wire, &BackupId::parse(&wrong_pin)?).err(),
        Some(Error::Binding)
    );
    Ok(())
}

#[test]
fn head_refusal_vectors_and_independent_evidence() -> TestResult {
    let marker = marker()?;
    let writer = writer()?;
    let codecs: Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/format1/codecs.json"))?;
    let cases = get(&codecs, "done")?.as_object().ok_or("codec cases")?;
    for (name, case) in cases.iter().filter(|(name, _)| name.starts_with("head.")) {
        let input = get(case, "in")?;
        let fixture = source(txt(input, "fixture")?)?;
        let path = input
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(txt(fixture, "path")?);
        let wire = if input.get("path").is_some() {
            self::wire(txt(input, "fixture")?)?
        } else {
            mutation(input)?
        };
        let trusted = input.get("trusted").and_then(Value::as_bool) == Some(true);
        let authority = if trusted {
            Authority::Writer(&writer)
        } else {
            Authority::Public
        };
        let operation = if input.get("read_only").and_then(Value::as_bool) == Some(true) {
            Operation::ReadOnly
        } else {
            Operation::Strict
        };
        let checked = inspect(&wire, path, &marker, authority, operation);
        let output = get(case, "out")?;
        let certificate_ok = !matches!(
            name.as_str(),
            "head.short"
                | "head.bad_certificate_ed"
                | "head.bad_certificate_ml"
                | "head.bad_first"
                | "head.bad_salt"
                | "head.bad_term"
                | "head.bad_writer"
        );
        assert_eq!(checked.certificate.is_ok(), certificate_ok, "{name}");
        if let Some(reason) = output.get("refuse").and_then(Value::as_str) {
            rejects(checked.admission, reason)?;
        } else {
            assert!(flag(output, "accept")?);
            let warning = output.get("warn").map(|_| SignatureWarning::Head);
            assert_eq!(checked.admission?.signature_warning(), warning, "{name}");
            assert_eq!(checked.tag_evidence.is_some(), trusted, "{name}");
        }
    }
    Ok(())
}

#[test]
fn head_names_and_authentication_paths() -> TestResult {
    let marker = marker()?;
    let founder = FounderRoot::from_words(phrase("founder.words")?)?;
    let writer = writer()?;
    let browse = browse()?;
    for name in group("head", 9)? {
        let input = source(name)?;
        let path = txt(input, "path")?;
        let wire = wire(name)?;
        let destination = DestinationId::parse(&bin(input, "dest")?)?;
        let marker = Marker::new(destination, marker.identity().clone());
        let parsed = HeadName::parse(path)?;
        assert_eq!(parsed.to_string(), path);
        assert_eq!(
            TermDirectory::parse(&parsed.directory.to_string())?,
            parsed.directory
        );
        let checked = inspect(&wire, path, &marker, Authority::Public, Operation::Strict);
        if name == "head.term2_zero_first" {
            rejects(checked.admission, "head number")?;
            assert!(checked.certificate.is_err());
            continue;
        }
        let certified = checked.certificate?;
        let head = checked.admission?;
        assert_eq!(
            parsed,
            HeadName::new(
                certified.term(),
                certified.salt(),
                head.binding().generation
            )
        );
        assert!(
            inspect(
                &wire,
                path,
                &marker,
                Authority::Founder(&founder),
                Operation::Strict
            )
            .tag_evidence
            .is_some()
        );
        assert!(
            inspect(
                &wire,
                path,
                &marker,
                Authority::Browse(&browse),
                Operation::Strict
            )
            .admission
            .is_ok()
        );
        let from_writer = inspect(
            &wire,
            path,
            &marker,
            Authority::Writer(&writer),
            Operation::Strict,
        );
        assert_eq!(
            from_writer.tag_evidence.is_some(),
            certified.term() == writer.term()
        );
        assert!(from_writer.admission.is_ok());
    }
    Ok(())
}

#[test]
fn founder_and_writer_seal_the_certified_head() -> TestResult {
    let marker = marker()?;
    let founder = FounderRoot::from_words(phrase("founder.words")?)?;
    let writer = writer()?;
    let original = wire("head.1")?;
    let path = txt(source("head.1")?, "path")?;
    let checked = inspect(
        &original,
        path,
        &marker,
        Authority::Writer(&writer),
        Operation::Strict,
    );
    let publication = checked.admission?.publication();
    let term = checked.certificate?;
    for sealed in [
        HeadDraft::new(&writer, &marker, publication)?.sign()?,
        founder.seal_head(&term, &marker, publication)?,
    ] {
        assert_eq!(sealed.name().to_string(), path);
        assert_eq!(sealed.as_bytes().get(..5583), original.get(..5583));
        assert!(
            inspect(
                sealed.as_bytes(),
                path,
                &marker,
                Authority::Writer(&writer),
                Operation::Strict
            )
            .admission
            .is_ok()
        );
    }
    let head = inspect(
        &original,
        path,
        &marker,
        Authority::Public,
        Operation::Strict,
    )
    .admission?;
    head.check_code(&CatalogCode::parse(string(target("head.1.code")?)?)?)?;
    head.check_parent(publication.parent)?;
    head.check_version(publication.version)?;
    let case = source("head.version_mismatch")?;
    let mismatched = wire(txt(case, "fixture")?)?;
    let wrong = inspect(
        &mismatched,
        path,
        &marker,
        Authority::Public,
        Operation::Strict,
    )
    .admission?;
    rejects(wrong.check_version(publication.version), "head version")?;
    Ok(())
}

#[test]
fn manifest_vector_opens_with_each_credential() -> TestResult {
    let scratch = tempfile::tempdir()?;
    let marker = marker()?;
    let writer = writer()?;
    let founder = FounderRoot::from_words(phrase("founder.words")?)?;
    let head_wire = wire("head.1")?;
    let head_path = txt(source("head.1")?, "path")?;
    let head = inspect(
        &head_wire,
        head_path,
        &marker,
        Authority::Founder(&founder),
        Operation::Strict,
    )
    .admission?;
    let manifest_wire = wire("manifest")?;
    let manifest = Manifest::parse(&manifest_wire, &head)?;
    let mut roundtrip = Vec::new();
    manifest.encode(&mut roundtrip)?;
    assert_eq!(roundtrip, manifest_wire);
    let slots = [
        Slot::parse(&wire("slot.coowner")?)?,
        Slot::parse(&wire("slot.reader")?)?,
    ];
    manifest.check_slots(&slots)?;
    rejects(manifest.check_slots(&slots[..1]), "manifest slots")?;
    let Member::Reader(reader) =
        manifest.open_member(&marker, &Root::from_words(phrase("reader.words")?)?)?
    else {
        return Err("expected reader slot".into());
    };
    let Member::CoOwner(coowner) =
        manifest.open_member(&marker, &Root::from_words(phrase("coowner.words")?)?)?
    else {
        return Err("expected co-owner slot".into());
    };
    rejects(
        manifest.open_member(&marker, founder.as_recipient()),
        "no manifest slot opens",
    )?;
    let corrupted = mutation(source("head.signature_failure_read")?)?;
    rejects(
        inspect(
            &corrupted,
            head_path,
            &marker,
            Authority::Writer(&coowner),
            Operation::ReadOnly,
        )
        .admission,
        "head signature",
    )?;
    for maps in [
        manifest.open_as_founder(&founder, scratch.path())?,
        manifest.open_as_writer(&writer, scratch.path())?,
        manifest.open_as_writer(&coowner, scratch.path())?,
        manifest.open_as_reader(&reader, scratch.path())?,
    ] {
        assert_map(maps.names(), "map.names")?;
        assert_map(maps.content(), "map.content")?;
    }
    let browse = browse()?;
    assert_map(
        &manifest.open_as_browser(&browse, scratch.path())?,
        "map.names",
    )?;
    let wrong_epoch = writer.browse_credential(head.binding().epoch.next()?)?;
    assert!(
        inspect(
            &head_wire,
            head_path,
            &marker,
            Authority::Browse(&wrong_epoch),
            Operation::Strict
        )
        .admission
        .is_ok()
    );
    rejects(
        manifest.open_as_browser(&wrong_epoch, scratch.path()),
        "credential binding does not match",
    )?;
    Ok(())
}

fn assert_map(map: &PageMap, fixture: &str) -> TestResult {
    let mut encoded = Zeroizing::new(Vec::new());
    map.encode(&mut *encoded)?;
    assert!(encoded.as_slice() == wire(fixture)?, "map {fixture}");
    Ok(())
}

fn binding(input: &Value) -> TestResult<ManifestBinding> {
    Ok(ManifestBinding {
        destination: DestinationId::parse(&bin(input, "dest")?)?,
        generation: Generation::new(number(input, "gen")?)?,
        term: Term::new(u32::try_from(number(input, "term")?)?)?,
        epoch: Epoch::new(u32::try_from(number(input, "epoch")?)?)?,
    })
}

fn seal_bound_head(
    writer: &WriterCredential,
    marker: &Marker,
    wire: &[u8],
    hash: blake3::Hash,
    commitment: blake3::Hash,
) -> TestResult<crate::format1::head::SealedHead> {
    let input = source("manifest")?;
    let bind = binding(input)?;
    Ok(HeadDraft::new(
        writer,
        marker,
        Publication {
            generation: bind.generation,
            epoch: bind.epoch,
            version: 3,
            manifest: ManifestExtent::new(wire.len() as u64, hash)?,
            commitment,
            parent: None,
        },
    )?
    .sign()?)
}

#[test]
fn manifest_refusal_vectors() -> TestResult {
    let base = source("manifest")?;
    let binding = binding(base)?;
    for suffix in [
        "bad_dest",
        "bad_epoch",
        "bad_format",
        "bad_generation",
        "bad_hash",
        "bad_magic",
        "bad_slots",
        "bad_split",
        "bad_term",
    ] {
        let name = format!("manifest.{suffix}");
        let input = source(&name)?;
        let wire = mutation(input)?;
        let hash = if flag(input, "refresh_hash")? {
            blake3::hash(&wire)
        } else {
            hash(base, "hash")?
        };
        let extent = ManifestExtent::new(number(base, "length")?, hash)?;
        rejects(
            Envelope::parse(&wire, binding, extent),
            txt(target(&name)?, "refuse")?,
        )?;
    }
    let scratch = tempfile::tempdir()?;
    let marker = marker()?;
    let writer = writer()?;
    for name in ["manifest.bad_salt", "manifest.bad_stream"] {
        let input = source(name)?;
        let wire = mutation(input)?;
        let commitment = blake3::Hash::from_bytes(*bytes(&self::wire("image.commitment")?)?);
        let head = seal_bound_head(&writer, &marker, &wire, blake3::hash(&wire), commitment)?;
        let opened = inspect(
            head.as_bytes(),
            &head.name().to_string(),
            &marker,
            Authority::Writer(&writer),
            Operation::Strict,
        )
        .admission?;
        let manifest = Manifest::parse(&wire, &opened)?;
        rejects(
            manifest.open_as_writer(&writer, scratch.path()),
            "frame authentication failed",
        )?;
    }
    let input = source("manifest.piece_in_both")?;
    let wire = bin(input, "wire")?;
    let fixture = txt(input, "fixture")?;
    let head_wire = self::wire(fixture)?;
    let path = txt(source(fixture)?, "path")?;
    let head = inspect(
        &head_wire,
        path,
        &marker,
        Authority::Writer(&writer),
        Operation::Strict,
    )
    .admission?;
    let manifest = Manifest::parse(&wire, &head)?;
    rejects(
        manifest.open_as_writer(&writer, scratch.path()),
        txt(target("manifest.piece_in_both")?, "refuse")?,
    )?;
    Ok(())
}

#[test]
fn manifest_new_seals_roundtrip_and_retry() -> TestResult {
    let scratch = tempfile::tempdir()?;
    let marker = marker()?;
    let writer = writer()?;
    let bind = binding(source("manifest")?)?;
    let maps = ManifestMaps::new(names()?, content()?)?;
    let reader = Root::from_words(phrase("reader.words")?)?;
    let slot = writer.seal_slot(&reader.recipient_key()?, Role::Reader, bind.epoch)?;
    let slots = [Slot::parse(slot.as_bytes())?, slot];
    let mut sealed = writer.seal_manifest(
        &marker,
        bind.generation,
        bind.epoch,
        &slots,
        &maps,
        scratch.path(),
    )?;
    let (mut bytes, mut retry) = (Vec::new(), Vec::new());
    sealed.encode(&mut bytes)?;
    sealed.encode(&mut retry)?;
    assert_eq!(bytes, retry);
    assert_eq!(sealed.extent().length(), bytes.len() as u64);
    assert!(sealed.extent().name().matches_bytes(&bytes));
    let browse = writer.browse_credential(bind.epoch)?;
    let commitment = browse.commit(
        bind.generation,
        &maps.names().digest(),
        &maps.content().digest(),
    )?;
    let head = seal_bound_head(&writer, &marker, &bytes, sealed.extent().hash(), commitment)?;
    let admitted = inspect(
        head.as_bytes(),
        &head.name().to_string(),
        &marker,
        Authority::Writer(&writer),
        Operation::Strict,
    )
    .admission?;
    let manifest = Manifest::parse(&bytes, &admitted)?;
    assert_map(
        manifest.open_as_writer(&writer, scratch.path())?.names(),
        "map.names",
    )?;
    rejects(
        manifest.open_member(&marker, &reader),
        "multiple manifest slots open",
    )?;
    let wrong = seal_bound_head(
        &writer,
        &marker,
        &bytes,
        sealed.extent().hash(),
        blake3::hash(b"wrong"),
    )?;
    let admitted = inspect(
        wrong.as_bytes(),
        &wrong.name().to_string(),
        &marker,
        Authority::Writer(&writer),
        Operation::Strict,
    )
    .admission?;
    rejects(
        Manifest::parse(&bytes, &admitted)?.open_as_browser(&browse, scratch.path()),
        "head commitment",
    )?;
    Ok(())
}

#[test]
fn map_vectors_and_archive_names() -> TestResult {
    for (fixture, map) in [("map.names", names()?), ("map.content", content()?)] {
        assert_map(&map, fixture)?;
        let piece = map.pieces().first().ok_or("piece")?;
        let piece_fixture = txt(source(fixture)?, "piece")?;
        let piece_wire = wire(piece_fixture)?;
        piece.verify_bytes(&piece_wire)?;
        let name = piece.name();
        assert_eq!(ArchiveName::parse(&name.to_string())?, name);
        assert_eq!(name.object(), ArchiveObject::Piece);
        assert_eq!(name.hash(), hash(source(piece_fixture)?, "hash")?);
        assert_eq!(piece.length(), piece_wire.len() as u64);
    }
    for suffix in [
        "bad_coverage",
        "bad_index",
        "bad_pages",
        "bad_piece_count",
        "bad_size",
        "bad_slot",
        "trailing",
    ] {
        let name = format!("map.{suffix}");
        let wire = Zeroizing::new(mutation(source(&name)?)?);
        rejects(
            PageMap::decode(&wire, MapKind::Names),
            txt(target(&name)?, "refuse")?,
        )?;
    }
    let map = names()?;
    let piece = map.pieces().first().ok_or("piece")?;
    rejects(
        piece.verify_bytes(&mutation(source("piece.bad_hash")?)?),
        "piece hash",
    )?;
    let canary = target("canary")?;
    let body = bin(canary, "body")?;
    assert_eq!(body, wire("random.canary")?);
    let name = ArchiveName::canary(blake3::hash(&body));
    assert_eq!(ArchiveName::parse(&name.to_string())?, name);
    assert_eq!(
        format!("{}/{}", pin()?.namespace(), name),
        txt(canary, "path")?
    );
    for (object, fixture) in [
        (ArchiveObject::Manifest, "manifest"),
        (ArchiveObject::Pack, "pack"),
    ] {
        let name = object.name(hash(source(fixture)?, "hash")?);
        assert_eq!(ArchiveName::parse(&name.to_string())?, name);
        assert!(name.matches_bytes(&wire(fixture)?));
    }
    Ok(())
}

fn piece(id: u8, pages: u16, length: u64) -> std::io::Result<PieceRecord> {
    let key = PieceKey::parse(&[id; 32]).map_err(std::io::Error::other)?;
    PieceRecord::new(blake3::Hash::from_bytes([id; 32]), length, pages, key)
}

fn map(pages: u32, pieces: Vec<PieceRecord>, runs: Vec<PageRun>) -> std::io::Result<PageMap> {
    PageMap::new(pages, blake3::hash(b"image"), None, pieces, runs)
}

const fn run(piece: u32, first_slot: u16, pages: u16) -> PageRun {
    PageRun {
        piece,
        first_slot,
        pages,
    }
}

#[test]
fn independent_map_bounds_and_repeated_slots() -> TestResult {
    rejects(piece(1, 0, 25), "piece record")?;
    rejects(piece(1, 257, 25), "piece record")?;
    rejects(piece(1, 1, 24), "piece record")?;
    rejects(piece(1, 1, (2 << 20) + 1), "piece record")?;
    rejects(piece(1, 1, 9 + 65_552 + 16), "invalid sealed stream extent")?;
    assert!(piece(1, 256, 2 << 20).is_ok());
    rejects(map(1, vec![piece(0, 1, 25)?], vec![]), "map length")?;
    rejects(
        map(1, vec![piece(0, 1, 25)?], vec![run(0, 0, 1), run(0, 0, 1)]),
        "map length",
    )?;
    rejects(
        map(1, vec![piece(0, 3, 25)?], vec![run(0, 0, 1)]),
        "piece page limit",
    )?;
    rejects(
        map(1, vec![piece(0, 1, 25)?], vec![run(0, 0, 0)]),
        "run range",
    )?;
    rejects(
        map(2, vec![piece(0, 1, 25)?], vec![run(0, 0, 1)]),
        "run coverage",
    )?;
    rejects(
        map(
            2,
            vec![piece(0, 2, 25)?, piece(1, 1, 25)?],
            vec![run(0, 0, 2)],
        ),
        "unused piece",
    )?;
    for second in [0, 1] {
        rejects(
            map(
                2,
                vec![piece(1, 1, 25)?, piece(second, 1, 25)?],
                vec![run(0, 0, 1), run(1, 0, 1)],
            ),
            "piece order",
        )?;
    }
    let pieces = (0..67)
        .map(|i| piece(i, 1, 25))
        .collect::<std::io::Result<_>>()?;
    rejects(
        map(67, pieces, (0..67).map(|i| run(i, 0, 1)).collect()),
        "piece count",
    )?;
    let repeated = map(
        3,
        vec![piece(0, 2, 25)?],
        vec![run(0, 0, 1), run(0, 1, 1), run(0, 0, 1)],
    )?;
    let mut output = Zeroizing::new(Vec::new());
    repeated.encode(&mut *output)?;
    let decoded = PageMap::decode(&output, MapKind::Content)?;
    let mut again = Zeroizing::new(Vec::new());
    decoded.encode(&mut *again)?;
    assert!(again == output);
    rejects(ManifestMaps::new(names()?, repeated), "content digest")?;
    Ok(())
}

#[test]
fn object_names_refuse_noncanonical_paths() -> TestResult {
    let term = Term::new(1)?;
    let salt = TermSalt::parse(&[0; 32])?;
    let generation = Generation::new(1 << 62)?;
    let name = HeadName::new(term, &salt, generation);
    assert_eq!(HeadName::parse(&name.to_string())?, name);
    for path in [
        "heads/0000000001-b180b49b3aca8b79/00000000000000000000",
        "heads/0000000000-b180b49b3aca8b79/00000000000000000001",
        "heads/4294967296-b180b49b3aca8b79/00000000000000000001",
        "heads/0000000001-b180b49b3aca8b79/04611686018427387905",
        "heads/0000000001-B180b49b3aca8b79/00000000000000000001",
        "heads/0000000001-b180b49b3aca8b79/0000000000000000001",
        "heads/0000000001-b180b49b3aca8b79/+0000000000000000001",
        "heads/000000001-b180b49b3aca8b79/00000000000000000001",
    ] {
        assert!(HeadName::parse(path).is_err(), "{path}");
    }
    let digest = "ab".repeat(32);
    for path in [
        format!("catalog-pieces/ba/{digest}"),
        format!("catalog-pieces/ab/{digest}.canary"),
        format!("catalog-pieces/ab/{}", digest.to_uppercase()),
        format!("packs/ab/{digest}/"),
        format!("unknown/ab/{digest}"),
    ] {
        assert!(ArchiveName::parse(&path).is_err(), "{path}");
    }
    Ok(())
}

#[test]
fn head_builder_rejects_invalid_publications() -> TestResult {
    let marker = marker()?;
    let writer = writer()?;
    let original = wire("head.1")?;
    let path = txt(source("head.1")?, "path")?;
    let admitted = inspect(
        &original,
        path,
        &marker,
        Authority::Public,
        Operation::Strict,
    )
    .admission?;
    let publication = admitted.publication();
    let before = Publication {
        generation: Generation::new(3)?,
        ..publication
    };
    rejects(HeadDraft::new(&writer, &marker, before), "first generation")?;
    let version = Publication {
        version: 1 << 63,
        ..publication
    };
    rejects(HeadDraft::new(&writer, &marker, version), "head number")?;
    let parent = Publication {
        parent: Some(blake3::Hash::from_bytes([0; 32])),
        ..publication
    };
    rejects(HeadDraft::new(&writer, &marker, parent), "head parent")?;
    rejects(
        admitted.check_parent(Some(blake3::hash(b"different parent"))),
        "head parent",
    )?;
    let wrong = CatalogCode::new(
        publication.generation,
        blake3::hash(b"different catalog").as_bytes(),
    )?;
    rejects(admitted.check_code(&wrong), "head commitment")?;
    let founder = FounderRoot::from_words(phrase("reader.words")?)?;
    let wrong = Marker::new(*marker.destination(), founder.identity()?);
    assert_eq!(
        HeadDraft::new(&writer, &wrong, publication).err(),
        Some(Error::Binding)
    );
    assert_eq!(
        inspect(
            &original,
            path,
            &marker,
            Authority::Founder(&founder),
            Operation::ReadOnly
        )
        .admission
        .err(),
        Some(Error::Binding),
    );
    Ok(())
}

#[test]
fn tag_evidence_survives_certificate_and_placement_failures() -> TestResult {
    use crate::format1::sign::{HEAD_SIGNED_LEN, HeadMessage, WriterSigningKey};

    let marker = marker()?;
    let founder = FounderRoot::from_words(phrase("founder.words")?)?;
    let path = txt(source("head.1")?, "path")?;
    let mut wire = mutation(source("head.bad_certificate_ml")?)?;
    let message = HeadMessage::parse(wire.get(..HEAD_SIGNED_LEN).ok_or("prefix")?)?;
    let tag = founder.head_tag(&message)?;
    let owner = founder.owner(message.term()?, &message.salt()?)?;
    let signature = WriterSigningKey::new(&owner)?.sign_head(&message)?;
    let trailer = wire.get_mut(HEAD_SIGNED_LEN..).ok_or("head trailer")?;
    let (tag_out, sig_out) = trailer.split_at_mut(32);
    tag_out.copy_from_slice(tag.as_bytes());
    sig_out.copy_from_slice(signature.as_bytes());
    let authority = Authority::Founder(&founder);
    let checked = inspect(&wire, path, &marker, authority, Operation::ReadOnly);
    assert!(checked.certificate.is_err());
    let proof = checked.tag_evidence.ok_or("tag proves term")?;
    assert_eq!(proof.directory(), HeadName::parse(path)?.directory);
    assert_eq!(
        checked.admission?.signature_warning(),
        Some(SignatureWarning::Certificate)
    );
    rejects(
        inspect(&wire, path, &marker, authority, Operation::Strict).admission,
        "certificate",
    )?;
    let misplaced = inspect(
        &wire,
        "heads/elsewhere",
        &marker,
        authority,
        Operation::ReadOnly,
    );
    assert!(misplaced.tag_evidence.is_some());
    rejects(misplaced.admission, "head path")?;
    Ok(())
}

fn framed_manifest(names: u64, content: usize, slots: u8) -> TestResult<Vec<u8>> {
    let original = wire("manifest")?;
    let mut wire = original.get(..74).ok_or("manifest header")?.to_vec();
    *wire.last_mut().ok_or("slot count")? = slots;
    wire.extend_from_slice(&names.to_be_bytes());
    wire.resize(82 + usize::try_from(names)? + content, 0);
    Ok(wire)
}

#[test]
fn manifest_extent_and_split_limits() -> TestResult {
    let binding = binding(source("manifest")?)?;
    let check = |wire: &[u8], claimed: u64| -> TestResult {
        let extent = ManifestExtent::new(claimed, blake3::hash(wire))?;
        rejects(Envelope::parse(wire, binding, extent), "manifest extent")
    };
    let wire = framed_manifest(16, 16, 0)?;
    let extent = ManifestExtent::new(114, blake3::hash(&wire))?;
    assert!(Envelope::parse(&wire, binding, extent).is_ok());
    check(&wire, 115)?;
    rejects(ManifestExtent::new(113, extent.hash()), "manifest extent")?;
    assert!(ManifestExtent::new(1 << 40, extent.hash()).is_ok());
    rejects(
        ManifestExtent::new((1 << 40) + 1, extent.hash()),
        "manifest extent",
    )?;
    for (names, content, slots) in [
        (15, 17, 0),          // Short names tag.
        (17, 15, 0),          // Short content tag.
        (65_552 + 16, 16, 0), // Empty noninitial final names frame.
        (16, 65_552 + 16, 0), // Empty noninitial final content frame.
        (16, 16, 15),         // Count fits but the slots do not.
    ] {
        let wire = framed_manifest(names, content, slots)?;
        check(&wire, wire.len() as u64)?;
    }
    let writer = writer()?;
    let marker = marker()?;
    let scratch = tempfile::tempdir()?;
    let head = seal_bound_head(
        &writer,
        &marker,
        &wire,
        extent.hash(),
        blake3::hash(b"image"),
    )?;
    let admitted = inspect(
        head.as_bytes(),
        &head.name().to_string(),
        &marker,
        Authority::Public,
        Operation::Strict,
    )
    .admission?;
    let manifest = Manifest::parse(&wire, &admitted)?;
    rejects(
        manifest.open_as_browser(&browse()?, scratch.path()),
        "manifest extent",
    )?;
    Ok(())
}
