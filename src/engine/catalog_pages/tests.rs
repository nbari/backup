use super::{
    head::Head,
    manifest::{Image, Manifest, Run, seal_manifest},
    *,
};
use crate::utils::tag::CatalogKey;
use anyhow::anyhow;

fn location(namespace: &Namespace) -> Result<ManifestAt<'_>> {
    Ok(ManifestAt {
        namespace,
        destination: [17; 16],
        generation: Generation::new(7)?,
    })
}

fn image(pages: &[u8]) -> Result<Image> {
    Ok(Image {
        pages: u32::try_from(pages.len() / PAGE_SIZE as usize)?,
        digest: BlobDigest::of(pages).hash,
    })
}

fn run(piece: u32, slot: u16, count: u16) -> Run {
    Run { piece, slot, count }
}

fn error<T>(result: Result<T>) -> Result<String> {
    result
        .err()
        .map(|err| format!("{err:#}"))
        .ok_or_else(|| anyhow!("invalid object was accepted"))
}

#[test]
fn pages_round_trip_in_image_order() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&recipient);
    let namespace = Namespace::of(&public);
    let at = location(&namespace)?;
    let first = vec![0x41; PAGE_SIZE as usize];
    let second = vec![0x42; PAGE_SIZE as usize];
    let pages = [first.clone(), second.clone()].concat();
    let (piece, sealed) = seal_piece(&pages, &[public], &namespace, &scratch)?;
    let (other, sealed_again) = seal_piece(&pages, &[public], &namespace, &scratch)?;
    assert_ne!(piece.sealed, other.sealed);
    assert_eq!(
        open_piece(&sealed_again, other, &recipient, &namespace, &scratch)?.in_memory(),
        Some(pages.as_slice())
    );
    let image_order = [second, first].concat();
    let image = image(&image_order)?;
    let runs = [run(0, 1, 1), run(0, 0, 1)];
    let manifest = seal_manifest(image, &[piece], 2, runs.map(Ok), &[public], at, &scratch)?;
    let opened = Manifest::open(&manifest, manifest.digest(), &recipient, at, &scratch)?;
    assert_eq!(opened.image(), image);
    assert_eq!(opened.pieces().collect::<Result<Vec<_>>>()?, [piece]);
    assert_eq!(opened.runs().collect::<Result<Vec<_>>>()?, runs);
    let plain = open_piece(&sealed, piece, &recipient, &namespace, &scratch)?;
    let mut assembled = Vec::new();
    for run in opened.runs() {
        let offset = u64::from(run?.slot) * u64::from(PAGE_SIZE);
        let mut page = vec![0; PAGE_SIZE as usize];
        reader(&plain, offset).read_exact(&mut page)?;
        assembled.extend(page);
    }
    assert_eq!(assembled, image_order);
    assert_eq!(BlobDigest::of(&assembled).hash, opened.image().digest);
    Ok(())
}

#[test]
fn a_sealed_piece_does_not_contain_its_pages_in_plaintext() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let public = PublicKey::from(&StaticSecret::from([7; 32]));
    let namespace = Namespace::of(&public);
    // Use a page with no repeated pattern for compression to hide.
    let mut page = vec![0; PAGE_SIZE as usize];
    blake3::Hasher::new()
        .update(b"catalog page fixture")
        .finalize_xof()
        .fill(&mut page);
    let (_, sealed) = seal_piece(&page, &[public], &namespace, &scratch)?;
    let mut bytes = Vec::new();
    sealed.write_to(&mut bytes)?;
    let canary = page.get(..32).ok_or_else(|| anyhow!("short page"))?;
    assert!(!bytes.windows(canary.len()).any(|window| window == canary));
    Ok(())
}

#[test]
fn piece_context_includes_kind_namespace_and_identity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&recipient);
    let namespace = Namespace::of(&public);
    let other_namespace = Namespace::of(&PublicKey::from([8; 32]));
    let at = location(&namespace)?;
    let pages = vec![0; PAGE_SIZE as usize];
    let (piece, sealed) = seal_piece(&pages, &[public], &namespace, &scratch)?;
    assert!(
        error(open_piece(
            &sealed,
            piece,
            &recipient,
            &other_namespace,
            &scratch
        ))?
        .contains("unwrap")
    );
    assert!(Manifest::open(&sealed, sealed.digest(), &recipient, at, &scratch).is_err());

    let mut body = Vec::new();
    sealed.write_to(&mut body)?;
    let (prefix, tail) = body.split_at_mut(25);
    let id_byte = prefix
        .last_mut()
        .ok_or_else(|| anyhow!("missing piece id"))?;
    *id_byte ^= 1;
    let swapped = Spooled::of([Envelope::Manifest(at).prefix().as_slice(), tail].concat());
    let changed = Spooled::of(body);
    let changed_piece = Piece {
        sealed: changed.digest(),
        ..piece
    };
    assert!(
        error(open_piece(
            &changed,
            changed_piece,
            &recipient,
            &namespace,
            &scratch
        ))?
        .contains("unwrap")
    );
    assert!(
        error(Manifest::open(
            &swapped,
            swapped.digest(),
            &recipient,
            at,
            &scratch
        ))?
        .contains("unwrap")
    );

    Ok(())
}

#[test]
fn manifest_context_includes_namespace_destination_and_generation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&recipient);
    let namespace = Namespace::of(&public);
    let other_namespace = Namespace::of(&PublicKey::from([8; 32]));
    let at = location(&namespace)?;
    let pages = vec![0; PAGE_SIZE as usize];
    let (piece, _) = seal_piece(&pages, &[public], &namespace, &scratch)?;
    let manifest = seal_manifest(
        image(&pages)?,
        &[piece],
        1,
        [Ok(run(0, 0, 1))],
        &[public],
        at,
        &scratch,
    )?;
    for other_at in [
        ManifestAt {
            namespace: &other_namespace,
            ..at
        },
        ManifestAt {
            destination: [18; 16],
            ..at
        },
        ManifestAt {
            generation: Generation::new(8)?,
            ..at
        },
    ] {
        assert!(
            Manifest::open(&manifest, manifest.digest(), &recipient, other_at, &scratch).is_err()
        );
    }
    let mut original = Vec::new();
    manifest.write_to(&mut original)?;
    let (_, tail) = original.split_at(33);
    let other_at = ManifestAt {
        destination: [18; 16],
        generation: Generation::new(8)?,
        ..at
    };
    let changed = Spooled::of([Envelope::Manifest(other_at).prefix().as_slice(), tail].concat());
    assert!(
        error(Manifest::open(
            &changed,
            changed.digest(),
            &recipient,
            other_at,
            &scratch
        ))?
        .contains("unwrap")
    );
    Ok(())
}

#[test]
fn digest_and_length_are_checked_before_opening_and_finality_is_required() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&recipient);
    let namespace = Namespace::of(&public);
    let at = location(&namespace)?;
    let pages = vec![0; PAGE_SIZE as usize];
    let (piece, sealed) = seal_piece(&pages, &[public], &namespace, &scratch)?;
    let manifest = seal_manifest(
        image(&pages)?,
        &[piece],
        1,
        [Ok(run(0, 0, 1))],
        &[public],
        at,
        &scratch,
    )?;
    let wrong = StaticSecret::from([9; 32]);
    for (blob, is_piece) in [(&sealed, true), (&manifest, false)] {
        let open = |blob: &Spooled, digest, private: &StaticSecret| -> Result<()> {
            if is_piece {
                open_piece(
                    blob,
                    Piece {
                        sealed: digest,
                        ..piece
                    },
                    private,
                    &namespace,
                    &scratch,
                )?;
            } else {
                Manifest::open(blob, digest, private, at, &scratch)?;
            }
            Ok(())
        };
        let digest = blob.digest();
        for bad in [
            BlobDigest {
                hash: [0; 32],
                ..digest
            },
            BlobDigest {
                len: digest.len + 1,
                ..digest
            },
        ] {
            assert!(error(open(blob, bad, &wrong))?.contains("length or digest"));
        }
        assert!(error(open(blob, digest, &wrong))?.contains("unwrap"));

        let mut bytes = Vec::new();
        blob.write_to(&mut bytes)?;
        let last = bytes.pop().ok_or_else(|| anyhow!("empty envelope"))?;
        let truncated = Spooled::of(bytes.clone());
        bytes.extend([last, 0]);
        let extended = Spooled::of(bytes);
        for altered in [&truncated, &extended] {
            let err = error(open(altered, altered.digest(), &recipient))?;
            assert!(!err.contains("unwrap"), "{err}");
        }
    }
    assert!(
        open_piece(
            &sealed,
            Piece { pages: 2, ..piece },
            &recipient,
            &namespace,
            &scratch
        )
        .is_err()
    );
    assert!(seal_piece(&[], &[public], &namespace, &scratch).is_err());
    assert!(seal_piece(&[1], &[public], &namespace, &scratch).is_err());
    Ok(())
}

fn piece_entry(byte: u8, pages: u16) -> Piece {
    Piece {
        sealed: BlobDigest {
            len: 200,
            hash: [byte; 32],
        },
        pages,
    }
}

fn raw_map(page_count: u32, pieces: &[Piece], runs: &[Run]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend(PAGE_SIZE.to_be_bytes());
    bytes.extend(page_count.to_be_bytes());
    bytes.extend([9; 32]);
    bytes.extend(u32::try_from(pieces.len())?.to_be_bytes());
    for piece in pieces {
        bytes.extend(piece.sealed.hash);
        bytes.extend(piece.sealed.len.to_be_bytes());
        bytes.extend(piece.pages.to_be_bytes());
    }
    bytes.extend(u32::try_from(runs.len())?.to_be_bytes());
    for run in runs {
        bytes.extend(run.piece.to_be_bytes());
        bytes.extend(run.slot.to_be_bytes());
        bytes.extend(run.count.to_be_bytes());
    }
    Ok(bytes)
}

fn check_raw(raw: &[u8]) -> Result<Manifest> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    open_raw(raw, &scratch, &scratch)
}

fn open_raw(raw: &[u8], seal_scratch: &Scratch, open_scratch: &Scratch) -> Result<Manifest> {
    let recipient = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&recipient);
    let namespace = Namespace::of(&public);
    let at = location(&namespace)?;
    let sealed = seal(Envelope::Manifest(at), &[public], seal_scratch, |out| {
        Ok(out.write_all(raw)?)
    })?;
    Manifest::open(&sealed, sealed.digest(), &recipient, at, open_scratch)
}

#[test]
fn zero_padding_is_refused_before_it_can_spill() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let seal_scratch = Scratch::new(dir.path());
    let open_scratch = Scratch::new(dir.path().join("missing")).keeping_in_memory(128);
    let mut raw = raw_map(1, &[piece_entry(1, 1)], &[run(0, 0, 1)])?;
    assert!(open_raw(&raw, &seal_scratch, &open_scratch).is_ok());
    raw.resize(256 * 1024, 0);
    // A write beyond 128 bytes would try to spill into the missing directory.
    let err = error(open_raw(&raw, &seal_scratch, &open_scratch))?;
    assert!(err.contains("plaintext bound"), "{err}");
    Ok(())
}

#[test]
fn a_spilled_two_piece_map_replays_its_runs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path()).keeping_in_memory(64);
    let pieces = [piece_entry(1, 2), piece_entry(2, 4)];
    let mut raw = raw_map(4, &pieces, &[])?;
    raw.truncate(raw.len() - 4);
    raw.extend(hex::decode(concat!(
        "00000002",         // Two runs.
        "0000000100020002", // Piece 1, slot 2, count 2.
        "0000000000000002", // Piece 0, slot 0, count 2.
    ))?);
    let manifest = open_raw(&raw, &scratch, &scratch)?;
    assert!(manifest.is_spilled());
    assert_eq!(manifest.image().pages, 4);
    assert_eq!(manifest.pieces().collect::<Result<Vec<_>>>()?, pieces);
    for _ in 0..2 {
        assert_eq!(
            manifest.runs().collect::<Result<Vec<_>>>()?,
            [run(1, 2, 2), run(0, 0, 2)]
        );
    }
    Ok(())
}

#[test]
fn bad_run_extents_and_noncanonical_maps_are_refused() -> Result<()> {
    let piece = piece_entry(1, 4);
    for (pages, pieces, runs, why) in [
        (4, vec![piece], vec![run(0, 0, 0)], "invalid slot extent"),
        (4, vec![piece], vec![run(0, 3, 2)], "invalid slot extent"),
        (4, vec![piece], vec![run(0, u16::MAX, 2)], "overflows"),
        (4, vec![piece], vec![run(1, 0, 4)], "unknown piece"),
        (4, vec![piece], vec![run(0, 0, 3)], "do not cover"),
        (2, vec![piece], vec![run(0, 0, 3)], "exceed the image"),
        (4, vec![piece], vec![run(0, 0, 2), run(0, 1, 2)], "overlap"),
        (
            4,
            vec![piece],
            vec![run(0, 0, 2), run(0, 2, 2)],
            "can be joined",
        ),
        (
            4,
            vec![piece, piece_entry(2, 1)],
            vec![run(0, 0, 4)],
            "unreferenced",
        ),
        (4, vec![piece, piece], vec![run(0, 0, 4)], "duplicate"),
        (
            4,
            vec![piece_entry(2, 1), piece],
            vec![run(1, 0, 4)],
            "unordered",
        ),
    ] {
        let raw = raw_map(pages, &pieces, &runs)?;
        let err = error(check_raw(&raw))?;
        assert!(err.contains(why), "expected {why}, got {err}");
    }
    // Dead slots are allowed and slot order within a piece can differ from
    // image order, while the live slots still form a full image.
    let valid = raw_map(3, &[piece], &[run(0, 3, 1), run(0, 0, 2)])?;
    assert_eq!(check_raw(&valid)?.image().pages, 3);
    Ok(())
}

#[test]
fn manifest_counts_lengths_and_fetch_bounds_are_checked() -> Result<()> {
    let piece = piece_entry(1, 2);
    let run = run(0, 0, 2);
    for (pages, pieces, runs, why) in [
        (0, vec![piece], vec![run], "image page count"),
        (
            u32::try_from(IMAGE_MAX / u64::from(PAGE_SIZE))? + 1,
            vec![piece],
            vec![run],
            "image page count",
        ),
        (2, vec![], vec![run], "dictionary count"),
        (
            3,
            vec![piece, piece_entry(2, 1), piece_entry(3, 1)],
            vec![run],
            "dictionary count",
        ),
        (
            2,
            vec![piece_entry(1, PIECE_PAGES + 1)],
            vec![run],
            "piece page count",
        ),
        (2, vec![piece_entry(1, 0)], vec![run], "piece page count"),
        (
            2,
            vec![Piece {
                sealed: BlobDigest {
                    len: PIECE_MAX + 1,
                    ..piece.sealed
                },
                ..piece
            }],
            vec![run],
            "sealed piece length",
        ),
        (
            2,
            vec![piece_entry(1, 5)],
            vec![run],
            "plaintext fetch bound",
        ),
        (2, vec![piece], vec![], "run count"),
        (2, vec![piece], vec![run; 3], "run count"),
    ] {
        let err = error(check_raw(&raw_map(pages, &pieces, &runs)?))?;
        assert!(err.contains(why), "expected {why}, got {err}");
    }
    let mut raw = raw_map(2, &[piece], &[run])?;
    raw.push(0);
    assert!(error(check_raw(&raw))?.contains("trailing"));
    raw.truncate(raw.len() - 2);
    assert!(error(check_raw(&raw))?.contains("short page map"));

    let mut raw = raw_map(2, &[piece], &[run])?;
    raw.get_mut(..4)
        .ok_or_else(|| anyhow!("missing page size"))?
        .copy_from_slice(&8192_u32.to_be_bytes());
    assert!(error(check_raw(&raw))?.contains("page size"));
    Ok(())
}

#[test]
fn the_paged_head_authenticates_its_manifest_and_image() -> Result<()> {
    let key = CatalogKey::from(Zeroizing::new([11; 32]));
    let other = CatalogKey::from(Zeroizing::new([12; 32]));
    let generation = Generation::new(7)?;
    let image = [3; 32];
    let head = Head {
        generation,
        version: 3,
        destination: [17; 16],
        manifest: BlobDigest {
            len: 200,
            hash: [8; 32],
        },
        image_commitment: Head::commit_image(&key, generation, &image),
    };
    let bytes = head.encode(&key, &[])?;
    let destination = head.destination;
    let decoded = Head::decode(&key, &bytes, generation, destination)?;
    assert_eq!(decoded, head);
    decoded.verify_image(&key, &image)?;
    assert!(decoded.verify_image(&key, &[4; 32]).is_err());
    assert!(decoded.verify_image(&other, &image).is_err());
    assert!(Head::decode(&other, &bytes, generation, destination).is_err());
    assert!(Head::decode(&key, &bytes, Generation::new(8)?, destination).is_err());
    let sibling = Head {
        destination: [18; 16],
        ..head
    };
    let sibling_bytes = sibling.encode(&key, &[])?;
    assert_eq!(
        Head::decode(&key, &sibling_bytes, generation, sibling.destination)?,
        sibling
    );
    let err = error(Head::decode(&key, &sibling_bytes, generation, destination))?;
    assert!(err.contains("published at another destination"), "{err}");
    for offset in [0, 8, 9, 17, 25, 41, 49, 81, 113] {
        let mut changed = bytes.clone();
        *changed
            .get_mut(offset)
            .ok_or_else(|| anyhow!("missing head byte"))? ^= 1;
        assert!(
            Head::decode(&key, &changed, generation, destination).is_err(),
            "{offset}"
        );
    }
    let mut extended = bytes;
    extended.push(0);
    assert!(Head::decode(&key, &extended, generation, destination).is_err());
    assert!(
        Head::decode(
            &key,
            extended.get(..144).unwrap_or_default(),
            generation,
            destination
        )
        .is_err()
    );
    Ok(())
}

/// A piece, a manifest and a head that an earlier release (0.5.0) published
/// together: the piece and the manifest are envelopes of format 1, sealed to
/// the recipient 7…7, and the head is of format 2 under the catalog key 11…11.
const EARLIER_PIECE_BYTES: &str = concat!(
    "6261636b75705000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d197fc2c567dc03ee2aadf0ed86681dac24daa76e83ca55",
    "5875dd3be7376e530602050505050505050505050505341e501685d793ce2ee8e7d3633f959d539b84de2b8399ed7ffc",
    "e410f8bd597a966c8c9f4c3860089d95d3319704248802016f353e810fc7e0aad5447810e6700d367b706cf169609840",
    "868e21726ed9cfc0479bd1",
);
const EARLIER_PIECE_DIGEST: &str =
    "d06c98bfac76239125caacaa27d1ac778eea6c97e2452b55111e4240e0b740f8";
const EARLIER_PIECE_LENGTH: u64 = 155;

const EARLIER_MANIFEST_BYTES: &str = concat!(
    "6261636b75704d0001111111111111111111111111111111110000000000000007197fc2c567dc03ee2aadf0ed86681d",
    "ac24daa76e83ca555875dd3be7376e5306020606060606060606060606066e423623edbc7a13abf2c2c1744c0621a66c",
    "36a0ec16e910b4eb8b490d39422e8e9559793c93ac52aadff030860928c102018ad0e119f83d00a6eb47cbc7451869a2",
    "7f4f766b6dca4487c8b9e8f775abd0e5d3ea521a5cd1ccbfe0539ef52cc500fac47f057115442e82cf90b5ed89bb0994",
    "2bfb75d694d9fc77c79d87df371d24ba589a0814c5ee21958d97bcb86b0ccf5c8968e8422e2fafaa0dc698fd57d93917",
    "2aea2b8c9b5a343eae1d01",
);
const EARLIER_MANIFEST_DIGEST: &str =
    "e81f5f91307a16bd59d4355bacb5b43db0814b38410b35fa9a8d055966fef2ef";
const EARLIER_MANIFEST_LENGTH: u64 = 251;

const EARLIER_HEAD_BYTES: &str = concat!(
    "6261636b7570680002000000000000000700000000000000031111111111111111111111111111111100000000000000",
    "fbe81f5f91307a16bd59d4355bacb5b43db0814b38410b35fa9a8d055966fef2ef26b62e81f72997eeaf77692f1375aa",
    "7056d96e7a9e646e0b5baf7a9180d676360638de4b5b57c0be8e078b22092cd2bdcb0633a8d2b4700b27d6ada563150c",
    "b8",
);
const EARLIER_HEAD_DIGEST: &str =
    "c7129c23e39de6001ad2362b36fbb737516a6e1457ced7c151f1b9b983792b73";
const EARLIER_HEAD_LENGTH: u64 = 145;

fn known_digest(hash: &str, len: u64) -> Result<BlobDigest> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(hash, &mut bytes)?;
    Ok(BlobDigest { hash: bytes, len })
}

/// What an earlier release published is refused by its format, which the
/// error names: the head of format 2 and the manifest and the piece of
/// format 1, each read with the digest that names it and the key that
/// opened it then.
#[test]
fn objects_of_earlier_formats_are_refused_by_their_format() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = StaticSecret::from([7; 32]);
    let namespace = Namespace::of(&PublicKey::from(&recipient));
    let at = location(&namespace)?;
    let key = CatalogKey::from(Zeroizing::new([11; 32]));
    let head_bytes = hex::decode(EARLIER_HEAD_BYTES)?;
    assert_eq!(
        BlobDigest::of(&head_bytes),
        known_digest(EARLIER_HEAD_DIGEST, EARLIER_HEAD_LENGTH)?
    );
    let err = error(Head::decode(
        &key,
        &head_bytes,
        at.generation,
        at.destination,
    ))?;
    assert!(
        err.contains("paged head of format 2 is not supported"),
        "{err}"
    );

    let manifest = known_digest(EARLIER_MANIFEST_DIGEST, EARLIER_MANIFEST_LENGTH)?;
    let sealed = Spooled::of(hex::decode(EARLIER_MANIFEST_BYTES)?);
    let err = error(Manifest::open(&sealed, manifest, &recipient, at, &scratch))?;
    assert!(
        err.contains("catalog object of format 1 is not supported"),
        "{err}"
    );
    assert!(err.contains("backup new"), "{err}");

    let piece = Piece {
        sealed: known_digest(EARLIER_PIECE_DIGEST, EARLIER_PIECE_LENGTH)?,
        pages: 1,
    };
    let sealed = Spooled::of(hex::decode(EARLIER_PIECE_BYTES)?);
    let err = error(open_piece(&sealed, piece, &recipient, &namespace, &scratch))?;
    assert!(
        err.contains("catalog object of format 1 is not supported"),
        "{err}"
    );
    Ok(())
}

#[test]
fn a_newer_envelope_needs_a_newer_release_not_a_new_backup() -> Result<()> {
    for magic in [PIECE_MAGIC, MANIFEST_MAGIC] {
        let mut header = magic.to_vec();
        header.push(FORMAT + 1);
        let err = error(read_format(&mut header.as_slice(), magic))?;
        assert!(err.contains("newer release"), "{err}");
        assert!(!err.contains("backup new"), "{err}");
    }
    Ok(())
}

#[test]
fn a_rewrapped_piece_still_needs_the_original_frame_context() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&recipient);
    let namespace = Namespace::of(&PublicKey::from([8; 32]));
    let envelope = Envelope::Piece(&namespace, [13; 16]);
    let (wrapped, ephemeral) = crate::utils::crypto::encrypt(
        &[3; 32],
        &public,
        &wrapped_key_context(&envelope.content_id()),
    )?;
    let fixture = hex::decode(PIECE_2_BYTES)?;
    let mut changed = envelope.prefix();
    changed.push(1);
    changed.extend_from_slice(&ephemeral);
    changed.extend_from_slice(&wrapped);
    changed.extend_from_slice(
        fixture
            .get(PIECE_WRAPS_AT + 1 + 2 * WRAP_LEN..)
            .ok_or_else(|| anyhow!("missing envelope"))?,
    );
    let sealed = Spooled::of(changed);
    let piece = Piece {
        sealed: sealed.digest(),
        pages: 1,
    };
    let err = error(open_piece(&sealed, piece, &recipient, &namespace, &scratch))?;
    assert!(err.contains("content decryption failed"), "{err}");
    Ok(())
}

#[test]
fn a_full_piece_spills_and_requires_its_last_frame() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path()).keeping_in_memory(4096);
    let recipient = StaticSecret::from([7; 32]);
    let public = PublicKey::from(&recipient);
    let namespace = Namespace::of(&public);
    let mut pages = vec![0; PAGE_SIZE as usize * usize::from(PIECE_PAGES)];
    blake3::Hasher::new().finalize_xof().fill(&mut pages);
    let (piece, sealed) = seal_piece(&pages, &[public], &namespace, &scratch)?;
    assert_eq!(piece.pages, PIECE_PAGES);
    assert!(sealed.in_memory().is_none());
    let plain = open_piece(&sealed, piece, &recipient, &namespace, &scratch)?;
    assert_eq!(plain.digest(), BlobDigest::of(&pages));
    assert!(plain.in_memory().is_none());

    let mut bytes = Vec::new();
    sealed.write_to(&mut bytes)?;
    bytes.pop();
    let truncated = Spooled::of(bytes);
    let piece = Piece {
        sealed: truncated.digest(),
        ..piece
    };
    assert!(open_piece(&truncated, piece, &recipient, &namespace, &scratch).is_err());
    Ok(())
}

fn three() -> ([StaticSecret; 3], [PublicKey; 3]) {
    let secrets = [7, 9, 21].map(|byte| StaticSecret::from([byte; 32]));
    let publics = [0, 1, 2].map(|index| match secrets.get(index) {
        Some(secret) => PublicKey::from(secret),
        None => PublicKey::from([0; 32]),
    });
    (secrets, publics)
}

/// An object of format 2 sealed to three recipients opens with the private
/// key of each, not with another; it says its format and its count, and
/// each wrap more is one ephemeral key and one wrapped key longer.
#[test]
fn an_envelope_of_format_2_opens_for_each_of_its_recipients() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let (secrets, publics) = three();
    let namespace = Namespace::of(&publics[0]);
    let at = location(&namespace)?;
    let pages = vec![0x41; PAGE_SIZE as usize];
    let (piece, sealed) = seal_piece(&pages, &publics, &namespace, &scratch)?;
    let (_, alone) = seal_piece(&pages, &publics[..1], &namespace, &scratch)?;
    let bytes = sealed.in_memory().context("piece in memory")?;
    assert_eq!(bytes.get(8), Some(&FORMAT));
    assert_eq!(bytes.get(8 + 1 + 16), Some(&3));
    assert_eq!(
        sealed.digest().len,
        alone.digest().len + 2 * (32 + WRAPPED_LEN as u64)
    );
    let manifest = seal_manifest(
        image(&pages)?,
        &[piece],
        1,
        [Ok(run(0, 0, 1))],
        &publics,
        at,
        &scratch,
    )?;
    for secret in &secrets {
        let plain = open_piece(&sealed, piece, secret, &namespace, &scratch)?;
        assert_eq!(plain.digest(), BlobDigest::of(&pages));
        let opened = Manifest::open(&manifest, manifest.digest(), secret, at, &scratch)?;
        assert_eq!(opened.image(), image(&pages)?);
    }
    let stranger = StaticSecret::from([5; 32]);
    let err = error(open_piece(&sealed, piece, &stranger, &namespace, &scratch))?;
    assert!(
        err.contains("cannot unwrap the catalog object key"),
        "{err}"
    );
    let err = error(Manifest::open(
        &manifest,
        manifest.digest(),
        &stranger,
        at,
        &scratch,
    ))?;
    assert!(
        err.contains("cannot unwrap the catalog object key"),
        "{err}"
    );
    Ok(())
}

/// An object is sealed to 1 to 16 recipients, and one that says it has
/// none or more than 16 is refused before any wrap is tried.
#[test]
fn an_envelope_has_1_to_16_recipients() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let (secrets, publics) = three();
    let namespace = Namespace::of(&publics[0]);
    let pages = vec![0x41; PAGE_SIZE as usize];
    assert!(seal_piece(&pages, &[], &namespace, &scratch).is_err());
    let many = vec![publics[0]; MAX_RECIPIENTS + 1];
    assert!(seal_piece(&pages, &many, &namespace, &scratch).is_err());
    let (_, full) = seal_piece(
        &pages,
        many.get(..MAX_RECIPIENTS).context("short list")?,
        &namespace,
        &scratch,
    )?;
    let (_, sealed) = seal_piece(&pages, &publics, &namespace, &scratch)?;
    for count in [0, 17, 255] {
        let mut bytes = sealed.in_memory().context("piece in memory")?.to_vec();
        *bytes.get_mut(8 + 1 + 16).context("short piece")? = count;
        let changed = Spooled::of(bytes);
        let piece = Piece {
            sealed: changed.digest(),
            pages: 1,
        };
        let err = error(open_piece(
            &changed,
            piece,
            &secrets[0],
            &namespace,
            &scratch,
        ))?;
        assert!(err.contains("recipient count"), "{count}: {err}");
    }
    assert!(full.digest().len < PIECE_MAX);
    Ok(())
}

/// Where the count of wraps of a piece and of a manifest is: after the
/// magic, the format and the identity.
const PIECE_WRAPS_AT: usize = 8 + 1 + 16;
const MANIFEST_WRAPS_AT: usize = 8 + 1 + 16 + 8;
const WRAP_LEN: usize = 32 + WRAPPED_LEN;

/// The wraps of the envelope `bytes` whose count is at `at`.
fn wraps_of(bytes: &[u8], at: usize) -> Result<Vec<[u8; WRAP_LEN]>> {
    let count = usize::from(*bytes.get(at).context("short envelope")?);
    let wraps = bytes
        .get(at + 1..at + 1 + count * WRAP_LEN)
        .context("short envelope")?;
    Ok(wraps.as_chunks::<WRAP_LEN>().0.to_vec())
}

/// The envelope `bytes` with `wraps` in place of its own, and their count.
fn with_wraps(bytes: &[u8], at: usize, wraps: &[[u8; WRAP_LEN]]) -> Result<Spooled> {
    let own = usize::from(*bytes.get(at).context("short envelope")?);
    let mut changed = bytes.get(..at).context("short envelope")?.to_vec();
    changed.push(u8::try_from(wraps.len())?);
    for wrap in wraps {
        changed.extend_from_slice(wrap);
    }
    changed.extend_from_slice(
        bytes
            .get(at + 1 + own * WRAP_LEN..)
            .context("short envelope")?,
    );
    Ok(Spooled::of(changed))
}

/// The ways a wrap can be taken out, put in, put in another order or moved
/// from another object (`other`, of the same backup) of the envelope
/// `bytes` of three wraps.
fn changed_wraps(bytes: &[u8], other: &[u8], at: usize) -> Result<Vec<(&'static str, Spooled)>> {
    let own = wraps_of(bytes, at)?;
    let theirs = wraps_of(other, at)?;
    let ([first, second, third], [other_first, other_second, _]) =
        (own.as_slice(), theirs.as_slice())
    else {
        anyhow::bail!("three wraps");
    };
    Ok(vec![
        ("removed", with_wraps(bytes, at, &[*first, *third])?),
        (
            "added",
            with_wraps(bytes, at, &[*first, *second, *third, *other_first])?,
        ),
        (
            "reordered",
            with_wraps(bytes, at, &[*second, *first, *third])?,
        ),
        (
            "moved",
            with_wraps(bytes, at, &[*first, *other_second, *third])?,
        ),
    ])
}

/// A wrap of a piece or a manifest removed, added, put in another order or
/// moved from another piece or manifest of the same backup changes the
/// object's digest: it is refused by the digest its manifest or head names.
/// Even under a digest made its own, a moved wrap does not open for its
/// recipient: its associated data names the object it was made for.
#[test]
fn a_wrap_removed_added_reordered_or_moved_is_refused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let (secrets, publics) = three();
    let namespace = Namespace::of(&publics[0]);
    let at = location(&namespace)?;
    let pages = vec![0x41; PAGE_SIZE as usize];
    let (piece, sealed) = seal_piece(&pages, &publics, &namespace, &scratch)?;
    let (_, other) = seal_piece(&pages, &publics, &namespace, &scratch)?;
    let manifest = |at| {
        seal_manifest(
            image(&pages)?,
            &[piece],
            1,
            [Ok(run(0, 0, 1))],
            &publics,
            at,
            &scratch,
        )
    };
    let sealed_manifest = manifest(at)?;
    let other_manifest = manifest(ManifestAt {
        generation: Generation::new(8)?,
        ..at
    })?;
    let bytes = |spooled: &Spooled| -> Result<Vec<u8>> {
        Ok(spooled.in_memory().context("object in memory")?.to_vec())
    };
    for (what, changed) in changed_wraps(&bytes(&sealed)?, &bytes(&other)?, PIECE_WRAPS_AT)? {
        let err = error(open_piece(
            &changed,
            piece,
            &secrets[2],
            &namespace,
            &scratch,
        ))?;
        assert!(
            err.contains("length or digest differs"),
            "piece, {what}: {err}"
        );
        if what == "moved" {
            let piece = Piece {
                sealed: changed.digest(),
                pages: 1,
            };
            let err = error(open_piece(
                &changed,
                piece,
                &secrets[1],
                &namespace,
                &scratch,
            ))?;
            assert!(err.contains("cannot unwrap"), "piece, {what}: {err}");
        }
    }
    let changes = changed_wraps(
        &bytes(&sealed_manifest)?,
        &bytes(&other_manifest)?,
        MANIFEST_WRAPS_AT,
    )?;
    for (what, changed) in changes {
        let err = error(Manifest::open(
            &changed,
            sealed_manifest.digest(),
            &secrets[2],
            at,
            &scratch,
        ))?;
        assert!(
            err.contains("length or digest differs"),
            "manifest, {what}: {err}"
        );
        if what == "moved" {
            let err = error(Manifest::open(
                &changed,
                changed.digest(),
                &secrets[1],
                at,
                &scratch,
            ))?;
            assert!(err.contains("cannot unwrap"), "manifest, {what}: {err}");
        }
    }
    Ok(())
}

const PIECE_2_BYTES: &str = concat!(
    "6261636b7570500002af93c0788423374c635007fd56d7eec70281343296ba6780b215b64bc05be90a4913d1eb1cea06",
    "ce0f34e97182fa753d1f02f947c07352a4cc7150be6486f8acd94cba8af90cd2d88aa3e0f4f6527f337d5e953449fd91",
    "66fc7263d306cb531f9b98d9f2a06182bb4ae92e94a13b559abdcc73a4817c26907ed1ac355e4e4836ce1ff4a533e519",
    "ac364b997d771f0275cbbcbc9cbd3f3d15efe71e4c47a809a8eb8ce5214f057ed64c51ad61c57d835c6270fbf944c683",
    "c757bfd6ad7d544679ae7215729dfe3b6236ad980201243563d5b842cfb4ffff1eb97c140d17a936e7b77235e0e50ac5",
    "0e8a5b2e9fed29a4",
);
const MANIFEST_2_BYTES: &str = concat!(
    "6261636b75704d00021111111111111111111111111111111100000000000000070256cc0e0fc8e59cd75bb8fbdbe0b4",
    "62c9bf929dbcd5e6f6e20f3378bfae421b3d021440e5e7c77864e1beacdba02137780e3aeb9dd9ef279bf49a25b408a4",
    "d6159ca81086677d08d4b49d2e585b6bdbb54d0e0527aff7ef2f96ea837e17fd855af119d3af61c4ac4b7301de87f7ce",
    "47257d658bc24d2e1a15ec8f67d94c0234a7f9fdda927a080087cab69c49cca5730c56b793e25ddb1ca4ac1ef67f732a",
    "028207aa5f3d2349c088f339d4ef3b5174b42d30e83ee2709122ab17020192b09a361a15bc90e0d8f195a4432885ff3f",
    "fa5687db0464fe86c111321c5510a62ae395cf53a482eaa29107e73fcd0ecfc63d21b7191593fe86d78ca8c0e66ba637",
    "124eff680b1e371cbc7e3604d9b804cd1b5e4d87854611e344da6e2419de06ce06ba4bae6c0a31b98d2a9c6170ab8578",
    "6bb58cb74fea0914b6d481ac",
);
const HEAD_3_BYTES: &str = concat!(
    "6261636b7570680003000000000000000700000000000000031111111111111111111111111111111100000000000001",
    "5ca8bcd59f6c64d28488467c04830bc3a4d6190680b5843ccc65076e011cc7de6626b62e81f72997eeaf77692f1375aa",
    "7056d96e7a9e646e0b5baf7a9180d6763600399ea9a38464cdc7571c311b27dd037fb61ed3dacaaafde532ff402ae62d",
    "ab02",
);

/// A piece and a manifest of format 2, sealed once by this implementation to
/// the recipients 7…7 and 9…9 (in that order), and the head of format 3
/// that names them under the catalog key 11…11, still open together with
/// either private key: the formats are what they were.
#[test]
fn known_piece_and_manifest_of_format_2_and_head_of_format_3_open_together() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let (secrets, publics) = three();
    let namespace = Namespace::of(&publics[0]);
    let at = location(&namespace)?;
    let key = CatalogKey::from(Zeroizing::new([11; 32]));
    let head_bytes = hex::decode(HEAD_3_BYTES)?;
    let head = Head::decode(&key, &head_bytes, at.generation, at.destination)?;
    assert_eq!(head.encode(&key, &[])?, head_bytes);
    let pages = vec![0x41; PAGE_SIZE as usize];
    let sealed_manifest = Spooled::of(hex::decode(MANIFEST_2_BYTES)?);
    let sealed_piece = Spooled::of(hex::decode(PIECE_2_BYTES)?);
    for secret in secrets.get(..2).context("two recipients")? {
        let manifest = Manifest::open(&sealed_manifest, head.manifest, secret, at, &scratch)?;
        assert_eq!(manifest.image(), image(&pages)?);
        head.verify_image(&key, &manifest.image().digest)?;
        let pieces = manifest.pieces().collect::<Result<Vec<_>>>()?;
        let [piece] = pieces.as_slice() else {
            return Err(anyhow!("one piece"));
        };
        let plain = open_piece(&sealed_piece, *piece, secret, &namespace, &scratch)?;
        assert_eq!(plain.digest(), BlobDigest::of(&pages));
    }
    Ok(())
}
