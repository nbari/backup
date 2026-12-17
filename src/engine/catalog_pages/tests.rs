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
    let (piece, sealed) = seal_piece(&pages, &public, &namespace, &scratch)?;
    let (other, sealed_again) = seal_piece(&pages, &public, &namespace, &scratch)?;
    assert_ne!(piece.sealed, other.sealed);
    assert_eq!(
        open_piece(&sealed_again, other, &recipient, &namespace, &scratch)?.in_memory(),
        Some(pages.as_slice())
    );
    let image_order = [second, first].concat();
    let image = image(&image_order)?;
    let runs = [run(0, 1, 1), run(0, 0, 1)];
    let manifest = seal_manifest(image, &[piece], 2, runs.map(Ok), &public, at, &scratch)?;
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
    let (_, sealed) = seal_piece(&page, &public, &namespace, &scratch)?;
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
    let (piece, sealed) = seal_piece(&pages, &public, &namespace, &scratch)?;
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
    let (piece, _) = seal_piece(&pages, &public, &namespace, &scratch)?;
    let manifest = seal_manifest(
        image(&pages)?,
        &[piece],
        1,
        [Ok(run(0, 0, 1))],
        &public,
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
    let (piece, sealed) = seal_piece(&pages, &public, &namespace, &scratch)?;
    let manifest = seal_manifest(
        image(&pages)?,
        &[piece],
        1,
        [Ok(run(0, 0, 1))],
        &public,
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
    assert!(seal_piece(&[], &public, &namespace, &scratch).is_err());
    assert!(seal_piece(&[1], &public, &namespace, &scratch).is_err());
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
    let sealed = seal(Envelope::Manifest(at), &public, seal_scratch, |out| {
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
    let bytes = head.encode(&key)?;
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
    let sibling_bytes = sibling.encode(&key)?;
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

const PIECE_BYTES: &str = concat!(
    "6261636b75705000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d197fc2c567dc03ee2aadf0ed86681dac24daa76e83ca55",
    "5875dd3be7376e530602050505050505050505050505341e501685d793ce2ee8e7d3633f959d539b84de2b8399ed7ffc",
    "e410f8bd597a966c8c9f4c3860089d95d3319704248802016f353e810fc7e0aad5447810e6700d367b706cf169609840",
    "868e21726ed9cfc0479bd1",
);
const PIECE_DIGEST: &str = "d06c98bfac76239125caacaa27d1ac778eea6c97e2452b55111e4240e0b740f8";
const PIECE_LENGTH: u64 = 155;

const MANIFEST_BYTES: &str = concat!(
    "6261636b75704d0001111111111111111111111111111111110000000000000007197fc2c567dc03ee2aadf0ed86681d",
    "ac24daa76e83ca555875dd3be7376e5306020606060606060606060606066e423623edbc7a13abf2c2c1744c0621a66c",
    "36a0ec16e910b4eb8b490d39422e8e9559793c93ac52aadff030860928c102018ad0e119f83d00a6eb47cbc7451869a2",
    "7f4f766b6dca4487c8b9e8f775abd0e5d3ea521a5cd1ccbfe0539ef52cc500fac47f057115442e82cf90b5ed89bb0994",
    "2bfb75d694d9fc77c79d87df371d24ba589a0814c5ee21958d97bcb86b0ccf5c8968e8422e2fafaa0dc698fd57d93917",
    "2aea2b8c9b5a343eae1d01",
);
const MANIFEST_DIGEST: &str = "e81f5f91307a16bd59d4355bacb5b43db0814b38410b35fa9a8d055966fef2ef";
const MANIFEST_LENGTH: u64 = 251;

const HEAD_BYTES: &str = concat!(
    "6261636b7570680002000000000000000700000000000000031111111111111111111111111111111100000000000000",
    "fbe81f5f91307a16bd59d4355bacb5b43db0814b38410b35fa9a8d055966fef2ef26b62e81f72997eeaf77692f1375aa",
    "7056d96e7a9e646e0b5baf7a9180d676360638de4b5b57c0be8e078b22092cd2bdcb0633a8d2b4700b27d6ada563150c",
    "b8",
);
const HEAD_DIGEST: &str = "c7129c23e39de6001ad2362b36fbb737516a6e1457ced7c151f1b9b983792b73";
const HEAD_LENGTH: u64 = 145;

const IMAGE_DIGEST: &str = "4598e001cd6e4c4fe4aa57bb055c11f1cbe10b3e0def42de0da8ec4036500f6c";

fn known_digest(hash: &str, len: u64) -> Result<BlobDigest> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(hash, &mut bytes)?;
    Ok(BlobDigest { hash: bytes, len })
}

#[test]
fn known_piece_manifest_and_head_open_together() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = StaticSecret::from([7; 32]);
    let namespace = Namespace::of(&PublicKey::from(&recipient));
    let at = location(&namespace)?;
    let key = CatalogKey::from(Zeroizing::new([11; 32]));
    let head_bytes = hex::decode(HEAD_BYTES)?;
    assert_eq!(
        BlobDigest::of(&head_bytes),
        known_digest(HEAD_DIGEST, HEAD_LENGTH)?
    );
    let head = Head::decode(&key, &head_bytes, at.generation, at.destination)?;
    assert_eq!(head.version, 3);
    assert_eq!(head.destination, at.destination);
    assert_eq!(
        head.manifest,
        known_digest(MANIFEST_DIGEST, MANIFEST_LENGTH)?
    );
    assert_eq!(head.encode(&key)?, head_bytes);

    let sealed = Spooled::of(hex::decode(MANIFEST_BYTES)?);
    let manifest = Manifest::open(&sealed, head.manifest, &recipient, at, &scratch)?;
    assert_eq!(
        manifest.image(),
        Image {
            pages: 1,
            digest: known_digest(IMAGE_DIGEST, u64::from(PAGE_SIZE))?.hash,
        }
    );
    head.verify_image(&key, &manifest.image().digest)?;
    let piece = Piece {
        sealed: known_digest(PIECE_DIGEST, PIECE_LENGTH)?,
        pages: 1,
    };
    assert_eq!(manifest.pieces().collect::<Result<Vec<_>>>()?, [piece]);
    assert_eq!(manifest.runs().collect::<Result<Vec<_>>>()?, [run(0, 0, 1)]);
    let sealed = Spooled::of(hex::decode(PIECE_BYTES)?);
    let plain = open_piece(&sealed, piece, &recipient, &namespace, &scratch)?;
    assert_eq!(
        plain.in_memory(),
        Some(vec![0x41; PAGE_SIZE as usize].as_slice())
    );
    assert_eq!(plain.digest().hash, manifest.image().digest);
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
    let fixture = hex::decode(PIECE_BYTES)?;
    let mut changed = envelope.prefix();
    let frame_at = changed.len() + ephemeral.len() + wrapped.len();
    changed.extend_from_slice(&ephemeral);
    changed.extend_from_slice(&wrapped);
    changed.extend_from_slice(
        fixture
            .get(frame_at..)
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
    let (piece, sealed) = seal_piece(&pages, &public, &namespace, &scratch)?;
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
