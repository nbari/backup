use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rusqlite::{Connection, Transaction, params};

use super::{SqliteCatalog, State};
use crate::format1::{
    sign::{BackupId, CertifiedTerm, CompositeSignature, FounderIdentity, WriterPublicKey},
    text::WriterCredential,
    tree::Epoch,
};

pub(crate) fn initialize_in(
    tx: &Transaction<'_>,
    writer: &WriterCredential,
    now: i64,
) -> Result<()> {
    let cert = writer.certificate();
    ensure!(
        cert.term().get() == 1 && cert.first_generation().get() == 1,
        "Expected the first format 1 term"
    );
    ensure!(
        State::read(tx)?.is_none(),
        "Format 1 writer state already exists"
    );
    tx.execute(
        "INSERT INTO Recipients(recipient_id,suite,public_key,role,added_at)
         VALUES(0,1,?1,0,?2)",
        params![cert.identity().recipient_key().as_bytes(), now],
    )?;
    install_certificate(tx, cert, Epoch::new(1)?)
}

// Local reads must not require a writer secret. Store just the public evidence
// needed to check the binding of the recipient's slot to the current term.
pub(crate) fn install_certificate(
    tx: &Transaction<'_>,
    cert: &CertifiedTerm,
    epoch: Epoch,
) -> Result<()> {
    super::super::save_backup_id_in(tx, cert.identity().backup())?;
    for (name, bytes) in [
        ("founder_signing", cert.identity().signing_key().as_bytes()),
        ("writer_signing", cert.writer_key().as_bytes()),
        ("term_signature", cert.signature().as_bytes()),
    ] {
        tx.execute(
            "INSERT INTO Config(name,value) VALUES(?1,?2)
             ON CONFLICT(name) DO UPDATE SET value=excluded.value",
            params![name, STANDARD.encode(bytes)],
        )?;
    }
    State::from_certificate(cert, epoch).write(tx)
}

fn public_bytes(db: &Connection, name: &str) -> Result<Vec<u8>> {
    let text: String = db.query_one("SELECT value FROM Config WHERE name=?1", [name], |row| {
        row.get(0)
    })?;
    STANDARD
        .decode(text)
        .context("Invalid public catalog identity")
}

type Profiles = Vec<(i64, [u8; 12])>;

impl SqliteCatalog {
    pub(crate) fn image_metadata(&self) -> Result<(i64, Profiles)> {
        let db = self.pool.get()?;
        let created_at = db.query_one(
            "SELECT coalesce((SELECT CAST(value AS INTEGER) FROM Config WHERE name='created_at'),
             (SELECT added_at FROM Recipients WHERE recipient_id=0))",
            [],
            |row| row.get(0),
        )?;
        let mut query = db.prepare_cached(
            "SELECT substr(name,9),value FROM Config WHERE name GLOB 'profile/*'",
        )?;
        let mut rows = query.query([])?;
        let mut profiles = Vec::new();
        while let Some(row) = rows.next()? {
            let number = row.get_ref(0)?.as_str()?.parse::<i64>()?;
            let bytes = STANDARD.decode(row.get_ref(1)?.as_str()?)?;
            profiles.push((number, bytes.as_slice().try_into()?));
        }
        if profiles.is_empty() {
            profiles.push((1, [0, 4, 0, 0, 0, 16, 0, 0, 0, 64, 0, 0]));
        }
        profiles.sort_unstable();
        Ok((created_at, profiles))
    }

    pub(crate) fn backup_id(&self) -> Result<BackupId> {
        let db = self.pool.get()?;
        Ok(State::require(&db)?.backup)
    }

    pub(crate) fn certificate(&self) -> Result<(CertifiedTerm, Epoch)> {
        let mut db = self.pool.get()?;
        let tx = db.transaction()?;
        let state = State::require(&tx)?;
        let founder: Vec<u8> = tx.query_one(
            "SELECT public_key FROM Recipients WHERE recipient_id=0",
            [],
            |row| row.get(0),
        )?;
        let identity = FounderIdentity::parse(
            &state.backup,
            &public_bytes(&tx, "founder_signing")?,
            &founder,
        )?;
        let writer = WriterPublicKey::parse(&public_bytes(&tx, "writer_signing")?)?;
        ensure!(
            state.writer_digest == blake3::hash(writer.as_bytes()),
            "The writer differs from the catalog's certified writer"
        );
        let cert = CertifiedTerm::verify(
            identity,
            state.term,
            state.salt,
            state.first,
            writer,
            CompositeSignature::parse(&public_bytes(&tx, "term_signature")?)?,
        )?;
        Ok((cert, state.epoch))
    }
}
