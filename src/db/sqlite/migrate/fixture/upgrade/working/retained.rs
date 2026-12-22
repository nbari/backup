use super::super::{FOUNDING_PHRASE, SqliteCatalog};
use super::{Capture, Working};
use crate::{
    engine::catalog_pages::{ManifestAt, head::Head, manifest::Manifest, recovery, testing::keys},
    storage::{
        BlobStore, Generation, Namespace, ObjectKey, Store,
        spool::{Scratch, Spooled},
    },
};
use anyhow::{Context as _, Result};
use std::{
    fs,
    io::{Read as _, Seek as _},
};

impl Working {
    pub(super) async fn check_retained(&self, capture: &Capture) -> Result<()> {
        let cfg = self.cfg.path();
        let destinations = SqliteCatalog::open_to_read(&cfg.join("t.db"))?.destinations()?;
        let founder = keys(FOUNDING_PHRASE)?;
        let namespace = Namespace::of(&founder.public_key);
        let scratch = Scratch::ready(cfg)?;
        for site in &capture.destinations {
            let dest = destinations
                .iter()
                .find(|d| d.id == site.id)
                .context("site")?;
            let store = Store::open(dest.kind, &dest.target, &namespace)?.context("store")?;
            let destination = dest.ident.context("marker identity")?;
            let current = site.current();
            for number in [8, 9] {
                let generation = Generation::new(number)?;
                let witness = format!("destination {}, generation {number}", site.id);
                // check_heads already compared these bytes. Follow the frozen
                // heads, not prune's proof or every object in current/: the
                // disk also held an unreferenced manifest.
                let bytes = fs::read(current.join("heads").join(number.to_string()))?;
                let head = Head::decode(&founder.catalog_key, &bytes, generation, destination)?;
                let check = async |key: ObjectKey| -> Result<Vec<u8>> {
                    let (family, digest) = match &key {
                        ObjectKey::CatalogManifest(d) => ("catalog-manifests", d),
                        ObjectKey::CatalogPiece(d) => ("catalog-pieces", d),
                        _ => anyhow::bail!("not a catalog object: {key}"),
                    };
                    let name = hex::encode(digest.hash);
                    let shard = name.get(..2).context("object shard")?;
                    let frozen = fs::read(current.join(family).join(shard).join(name))?;
                    let actual = store.get(&key, None).await;
                    assert!(
                        actual.is_ok(),
                        "{witness}: cannot read {key}: {:?}",
                        actual.err()
                    );
                    assert!(actual? == frozen, "{witness}: changed {key}");
                    Ok(frozen)
                };
                let sealed = check(ObjectKey::CatalogManifest(head.manifest)).await?;
                let at = ManifestAt {
                    namespace: &namespace,
                    destination,
                    generation,
                };
                let manifest = Manifest::open(
                    &Spooled::of(sealed),
                    head.manifest,
                    &founder.private_key,
                    at,
                    &scratch,
                )?;
                for piece in manifest.pieces() {
                    check(ObjectKey::CatalogPiece(piece?.sealed)).await?;
                }

                let mut image = recovery::assemble(
                    &store,
                    head,
                    &founder.identity,
                    &founder.private_key,
                    &scratch,
                    tempfile::tempfile_in(cfg)?,
                )
                .await
                .with_context(|| witness.clone())?;
                image.rewind()?;
                let mut bytes = Vec::new();
                image.read_to_end(&mut bytes)?;
                let commitment = Head::commit_image(
                    &founder.catalog_key,
                    generation,
                    blake3::hash(&bytes).as_bytes(),
                );
                let saved = site
                    .heads
                    .iter()
                    .find(|h| h.generation == number)
                    .context("frozen head")?;
                assert_eq!(hex::encode(commitment), saved.image_commitment, "{witness}");
            }
        }
        Ok(())
    }
}
