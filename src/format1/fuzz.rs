//! Parser entry points for the separate fuzz targets.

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
