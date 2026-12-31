use crate::{
    db::sqlite::{PackProposal, SqliteCatalog},
    engine::{lock::CatalogLock, pack::PackBuilder, seal::SealKeys},
    format1::{object_name::HeadName, tree::Generation},
    storage::{
        ObjectKey,
        spool::{Scratch, Spooled},
    },
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result};
use std::path::Path;

pub(super) fn sealed(
    catalog: &SqliteCatalog,
    lock: &std::sync::Arc<CatalogLock>,
    scratch: &Scratch,
    chunks: &[&[u8]],
) -> Result<(Spooled, PackProposal)> {
    let writer = catalog.format1_writer(lock)?;
    let keys = SealKeys::new(writer.credential()?.backup_keys())?;
    let session = writer.session_sealer(lock, 1)?;
    let mut builder = PackBuilder::new(scratch, session.pack_key()?)?;
    for &chunk in chunks {
        builder.push(chunk, keys.chunk(chunk))?;
    }
    builder.finish()
}

pub(super) fn name(catalog: &SqliteCatalog, number: u64) -> Result<HeadName> {
    let writer = catalog.prune_writer()?;
    Ok(HeadName::new(
        writer.term(),
        writer.certificate().salt(),
        Generation::new(number)?,
    ))
}

#[derive(Clone, Copy)]
pub(super) struct Witness {
    pub generation: u64,
    pub name: HeadName,
    pub manifest: BlobDigest,
}

pub(super) fn witnesses(catalog: &SqliteCatalog, dest: i64) -> Result<Vec<Witness>> {
    let db = rusqlite::Connection::open(catalog.db_path())?;
    catalog.prune_witnesses(dest)?.into_iter().map(|(generation,_)|{
        let (hash,len):([u8;32],i64)=db.query_one("SELECT hash,len FROM CatalogObjects WHERE dest_id=? AND kind='manifest' AND first_gen=?",rusqlite::params![dest,i64::try_from(generation)?],|r|Ok((r.get(0)?,r.get(1)?)))?;
        Ok(Witness{generation,name:name(catalog,generation)?, manifest:BlobDigest{hash,len:u64::try_from(len)?}})
    }).collect()
}

pub(super) fn closure(
    catalog: &SqliteCatalog,
    dest: i64,
    witness: Witness,
    mut visit: impl FnMut(ObjectKey) -> Result<()>,
) -> Result<()> {
    visit(ObjectKey::Format1Head(witness.name.into()))?;
    catalog.prune_objects(dest, witness.name, witness.manifest, visit)
}

pub(super) fn snapshot(catalog: &SqliteCatalog, path: &Path) -> Result<()> {
    rusqlite::Connection::open(catalog.db_path())?
        .execute("VACUUM INTO ?", [path.to_str().context("snapshot path")?])?;
    Ok(())
}

pub(super) fn fresh(catalog: &SqliteCatalog, dest: i64) -> Result<bool> {
    Ok(rusqlite::Connection::open(catalog.db_path())?.query_one(
        "SELECT publication_fresh FROM DestinationAttempts WHERE dest_id=?",
        [dest],
        |r| r.get(0),
    )?)
}

pub(super) fn pending_generation(catalog: &SqliteCatalog, dest: i64) -> Result<u64> {
    Ok(u64::try_from(
        rusqlite::Connection::open(catalog.db_path())?.query_one(
            "SELECT gen FROM Format1PublicationHeads WHERE dest_id=? AND state='pending'",
            [dest],
            |r| r.get::<_, i64>(0),
        )?,
    )?)
}
