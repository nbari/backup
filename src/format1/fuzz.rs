//! Parser entry points for the separate fuzz targets.

use std::path::Path;

use super::hpke::{ExportWrap, SessionWrap, Slot};
use super::kem::{Encapsulation, RecipientKey};
use super::random::PieceKey;
use super::sign::{BackupId, CompositeSignature, FounderPublicKey, HeadMessage, WriterPublicKey};
use super::text::{BrowseCredential, CatalogCode, KeyFile, SecretText, WriterCredential};
use super::tree::{DestinationId, ExportId, KeyIdent, ManifestSalt, SessionIdent, TermSalt};
use super::words::Words;

macro_rules! wire {
    ($name:ident, $type:ident) => {
        pub fn $name(input: &[u8]) {
            if let Ok(value) = $type::parse(input) {
                assert_eq!(value.as_bytes(), input);
            }
        }
    };
}

wire!(recipient_key, RecipientKey);
wire!(encapsulation, Encapsulation);
wire!(founder_signing_key, FounderPublicKey);
wire!(writer_signing_key, WriterPublicKey);
wire!(signature, CompositeSignature);
wire!(session_wrap, SessionWrap);
wire!(export_wrap, ExportWrap);
wire!(slot, Slot);
wire!(head, HeadMessage);

macro_rules! fixed_length {
    ($name:ident, $type:ident, $length:literal) => {
        pub fn $name(input: &[u8]) {
            assert_eq!($type::parse(input).is_ok(), input.len() == $length);
        }
    };
}

fixed_length!(backup_id, BackupId, 32);
fixed_length!(term_salt, TermSalt, 32);
fixed_length!(manifest_salt, ManifestSalt, 32);
fixed_length!(destination_id, DestinationId, 16);
fixed_length!(session_ident, SessionIdent, 16);
fixed_length!(export_id, ExportId, 16);
fixed_length!(key_ident, KeyIdent, 16);
fixed_length!(piece_key, PieceKey, 32);

macro_rules! secret_text {
    ($name:ident, $type:ident) => {
        pub fn $name(input: &[u8]) {
            if let Ok(text) = std::str::from_utf8(input)
                && let Ok(value) = $type::parse(SecretText::new(text.to_owned()))
            {
                assert!(
                    value
                        .to_text()
                        .is_ok_and(|canonical| $type::parse(canonical).is_ok())
                );
            }
        }
    };
}

secret_text!(words, Words);
secret_text!(browse, BrowseCredential);
secret_text!(writer, WriterCredential);
secret_text!(key_file, KeyFile);

pub fn recipient_text(input: &[u8]) {
    if let Ok(text) = std::str::from_utf8(input)
        && let Ok(key) = RecipientKey::from_recipient_text(text)
    {
        assert!(key.to_recipient_text().is_ok_and(|canonical| {
            RecipientKey::from_recipient_text(&canonical)
                .is_ok_and(|round_trip| round_trip.as_bytes() == key.as_bytes())
        }));
    }
}

pub fn reference_text(input: &[u8]) {
    if let Ok(text) = std::str::from_utf8(input)
        && let Ok(id) = BackupId::from_reference_text(text)
    {
        assert!(id.to_reference_text().is_ok_and(|canonical| {
            BackupId::from_reference_text(&canonical)
                .is_ok_and(|round_trip| id.matches(&round_trip))
        }));
    }
}

pub fn catalog_code(input: &[u8]) {
    if let Ok(text) = std::str::from_utf8(input)
        && let Ok(code) = CatalogCode::parse(text)
    {
        assert!(code.to_text().is_ok_and(|canonical| {
            CatalogCode::parse(&canonical).is_ok_and(|round_trip| {
                round_trip.generation == code.generation
                    && round_trip.commitment() == code.commitment()
            })
        }));
    }
}

pub fn sealed_stream(input: &[u8], scratch: &Path) {
    use super::sealed_stream::{StreamLength, open};

    let Some((len, wire)) = input.split_first_chunk::<8>() else {
        return;
    };
    let key = super::known_bytes::<32>(
        "638c3e50ddad99b0d238c992d23a20a8669c081a9b97af5dfd284ad4b8f77bae",
    );
    if let (Ok(length), Ok(key)) = (StreamLength::from_sealed(u64::from_be_bytes(*len)), key) {
        assert_eq!(StreamLength::from_plain(length.plain()).ok(), Some(length));
        let _ = open(wire, length, &key, b"frame vector", scratch);
    }
}

pub fn chunk_encoding(input: &[u8]) {
    use super::{
        chunk::{Encoding, MAX_CHUNK_LEN, seal_payload},
        tree::{ChunkIdKey, Codec, PackKey},
    };

    let Some((length, input)) = input.split_first_chunk::<4>() else {
        return;
    };
    let Some((&mode, data)) = input.split_first() else {
        return;
    };
    let key = PackKey::from_bytes(&[11; 32]);
    let naming = ChunkIdKey::from_bytes(&[12; 32]);
    let id = blake3::hash(data);
    let Ok(codec) = Codec::try_from(mode & 3) else {
        return;
    };
    if data.is_empty() || data.len() > MAX_CHUNK_LEN {
        return;
    }
    let mut wire = data.to_vec();
    // Authenticate mutated payloads on one path so they reach the decoder.
    if mode & 4 == 0 && seal_payload(&mut wire, &key, 0, &id, codec).is_err() {
        return;
    }
    let record = Encoding {
        id,
        codec,
        sequence: 0,
        plain_len: u32::from_be_bytes(*length) as usize,
        sealed_len: wire.len(),
        hash: blake3::hash(&wire),
    };
    let _ = record.open(&wire, &key, &naming);
}

pub fn inner_frame(input: &[u8], scratch: &Path) {
    use super::inner_frame::InnerFrame;

    let _ = InnerFrame::decode(input, input.len() as u64, 1 << 20, scratch);
}

pub fn pack(input: &[u8]) {
    use super::pack::{PackDigest, PackExtent};

    let Some((body, tail)) = input.split_first_chunk::<8>() else {
        return;
    };
    let Some((len, tail)) = tail.split_first_chunk::<8>() else {
        return;
    };
    let Some((hash, wire)) = tail.split_first_chunk::<32>() else {
        return;
    };
    let Ok(extent) = PackExtent::new(u64::from_be_bytes(*body), u64::from_be_bytes(*len)) else {
        return;
    };
    let digest = PackDigest {
        extent,
        hash: blake3::Hash::from_bytes(*hash),
    };
    let _ = digest.verify(wire);
    let max = extent.object_len() + 1;
    let ranges = wire.as_chunks::<8>().0.iter().map(|entry| {
        let (start, end) = entry.split_at(4);
        let start = start.try_into().map_or(0, u32::from_be_bytes);
        let end = end.try_into().map_or(0, u32::from_be_bytes);
        u64::from(start) % max..u64::from(end) % max
    });
    let _ = extent.check_encodings(ranges.clone());
    if let Ok(merged) = extent.read_ranges(ranges) {
        assert!(
            merged
                .iter()
                .all(|r| r.start < r.end && r.end <= extent.object_len())
        );
        assert!(merged.windows(2).all(|pair| {
            let Some([first, second]) = pair.first_chunk::<2>() else {
                return false;
            };
            first.end + 256 * 1024 < second.start
        }));
    }
}
