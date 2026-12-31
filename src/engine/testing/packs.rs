use anyhow::{Context as _, Result};

use crate::{
    db::sqlite::{PackProposal, SqliteCatalog},
    engine::{lock::CatalogLock, pack::PackBuilder, seal::SealKeys},
    storage::spool::{Scratch, Spooled},
};

pub(crate) fn seal_pack(
    catalog: &SqliteCatalog,
    scratch: &Scratch,
    chunks: &[&[u8]],
) -> Result<(Spooled, PackProposal)> {
    let path = catalog.db_path();
    let name = path
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .context("Missing name")?;
    let lock = std::sync::Arc::new(CatalogLock::try_acquire(
        path.parent().context("Missing configuration")?,
        name,
    )?);
    let writer = catalog.format1_writer(&lock)?;
    let keys = SealKeys::new(writer.credential()?.backup_keys())?;
    let session = writer.session_sealer(&lock, jiff::Timestamp::now().as_second())?;
    let mut builder = PackBuilder::new(scratch, session.pack_key()?)?;
    for bytes in chunks {
        builder.push(bytes, keys.chunk(bytes))?;
    }
    builder.finish()
}
