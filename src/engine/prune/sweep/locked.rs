//! A lock is evidence of a refused delete, never of a head or its contents.

use super::{
    CatalogSweepReport, Evidence, Index, ObjectKey, Outlet, Publisher, SqliteCatalog, publish,
};
use crate::{
    engine::{
        catalog_pages::{head::Head, recovery},
        prune::heads::{HeadLook, authenticate_head},
        wkey,
    },
    storage::{Namespace, Store},
    utils::tag::CatalogKey,
};
use anyhow::{Context, Result, ensure};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

/// The key cache can authenticate heads but cannot open a manifest.
/// Ask at most once, including when preflight already needed the phrase.
pub(in crate::engine::prune) struct Recipient<'a> {
    ask: Option<Box<dyn FnOnce() -> Result<Zeroizing<String>> + 'a>>,
    private: Option<StaticSecret>,
}

impl<'a> Recipient<'a> {
    pub(in crate::engine::prune) fn new(
        ask: impl FnOnce() -> Result<Zeroizing<String>> + 'a,
    ) -> Self {
        Self {
            ask: Some(Box::new(ask)),
            private: None,
        }
    }

    pub(in crate::engine::prune) fn unlock(
        &mut self,
        name: &str,
        catalog: &SqliteCatalog,
    ) -> Result<CatalogKey> {
        let ask = self.ask.take().context("no recipient key available")?;
        let keys = wkey::derive_backup_keys(name, catalog, ask)?;
        self.private = Some(keys.private_key);
        Ok(keys.identity.catalog_key)
    }
}

pub(super) async fn pin(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    index: &Index,
    recipient: &mut Recipient<'_>,
    report: &mut CatalogSweepReport,
) -> Result<()> {
    let catalog = crate::engine::prune::open_catalog(publisher.config_dir, publisher.name)?;
    let mut after = None;
    loop {
        let page = catalog.delete_intents_name_page(
            outlet.ident,
            after
                .as_ref()
                .map(|(name, id): &(String, i64)| ("head", name.as_str(), *id)),
            128,
        )?;
        if page.is_empty() {
            return Ok(());
        }
        for intent in page {
            let ObjectKey::Head(generation) = intent.key else {
                return Ok(());
            };
            ensure!(
                !intent.confirmed
                    && matches!(outlet.store, Store::S3(s3) if s3.locked(&intent.key)),
                "head {generation} has no current lock refusal"
            );
            let HeadLook::Authentic(head) =
                authenticate_head(publisher, outlet, &intent.key).await?
            else {
                anyhow::bail!("could not authenticate locked head {generation}");
            };
            pin_closure(publisher, outlet, index, head, &catalog, recipient)
                .await
                .inspect_err(|_| report.locked_closure_unreadable = true)
                .with_context(|| format!("cannot read the closure of locked head {generation}"))?;
            index.pin(&intent.key)?;
            report.locked_heads += 1;
            after = Some((intent.name, intent.id));
        }
    }
}

async fn pin_closure(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    index: &Index,
    head: Head,
    catalog: &SqliteCatalog,
    recipient: &mut Recipient<'_>,
) -> Result<()> {
    let generation = head.generation.get();
    index.pin(&ObjectKey::CatalogManifest(head.manifest))?;
    if let Some(anchor) = catalog.state_for_manifest(outlet.dest_id, generation, head.manifest)? {
        let evidence = publish::visit_closure_objects(
            (publisher.config_dir, publisher.name),
            publisher.scratch,
            (outlet.dest_id, generation, anchor, head.manifest),
            |key| {
                if matches!(key, ObjectKey::CatalogPiece(_)) {
                    index.pin(&key)?;
                }
                Ok(())
            },
        )
        .await?;
        if matches!(evidence, Evidence::Valid(())) {
            return Ok(());
        }
    }
    if recipient.private.is_none() {
        recipient.unlock(publisher.name, catalog).context(
            "local state unavailable; a recovery phrase is needed for the sealed manifest",
        )?;
    }
    let manifest = recovery::open_manifest(
        outlet.store,
        head,
        recipient
            .private
            .as_ref()
            .context("missing recipient key")?,
        &Namespace::of(&publisher.public_key),
        publisher.scratch,
    )
    .await?;
    head.verify_image(publisher.key, &manifest.image().digest)?;
    for piece in manifest.pieces() {
        index.pin(&ObjectKey::CatalogPiece(piece?.sealed))?;
    }
    Ok(())
}
