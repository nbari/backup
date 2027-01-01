//! Save everything possible before binding an answer to one exact loss set.
mod sites;
mod source;

use super::{
    lock::CatalogLock,
    recipients::{self, Unlocked},
    scratch,
    verify::{self, Finding, LossSearch},
    write::Recorder,
};
use crate::{
    db::sqlite::{
        SqliteCatalog,
        accept_loss::{Plan, Preview},
    },
    storage::spool::Scratch,
    utils::format::{escaped_path, escaped_text},
};
use anyhow::{Context, Result, bail, ensure};
use sites::Site;
use std::{io::Write, sync::Arc};

struct Session<'a> {
    catalog: &'a SqliteCatalog,
    lock: Arc<CatalogLock>,
    recorder: Recorder,
    unlocked: Unlocked,
    excluded: &'a [String],
    scratch: Scratch,
    plan: Plan,
}

pub(crate) async fn execute(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    phrase: &str,
    excluded: &[String],
    out: &mut impl Write,
    answer: impl FnOnce(u64) -> Result<bool>,
) -> Result<()> {
    catalog.ensure_writer_lock(&lock)?;
    catalog.check()?;
    let path = catalog.db_path();
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .context("Invalid backup name")?;
    let unlocked = recipients::unlock(catalog, recipients::parse_phrase(phrase)?, name)?;
    sites::validate(name, &catalog.destinations()?, excluded)?;
    // Admission and later publication share the same rule: leave staging alone.
    lock.create_proofs.keep_staging.get_or_init(|| ());
    let (mut directory, scratch) =
        scratch::scratch(path.parent().context("Missing backup directory")?)?;
    directory.remove_on_drop = true;
    directory.create_database_file("loss.sqlite")?;
    let session = Session {
        catalog,
        recorder: Recorder::new(catalog.clone(), lock.clone()),
        lock,
        unlocked,
        excluded,
        scratch,
        plan: Plan::open(catalog, &directory.path().join("loss.sqlite"))?,
    };
    writeln!(out, "Backup: {name}")?;
    for target in excluded {
        writeln!(out, "Detached, not searched: {}", escaped_text(target))?;
    }
    let sites = Box::pin(session.settle(name, out)).await?;
    let ids: Vec<_> = sites.iter().map(|s| s.place().dest_id).collect();
    session.check_copies(&sites).await?;
    session.first_search(name, &sites, &ids, out).await?;
    // Acknowledgement raises the floor. A subsequent admission also records
    // the highest observed generation. Do that before pinning data_version.
    for dest in catalog.destinations()? {
        if ids.contains(&dest.id) {
            Box::pin(super::format1::admit(catalog, session.lock.clone(), &dest))
                .await
                .with_context(|| format!("Cannot check {}", dest.display_label()))?;
        }
    }
    let preview = session.plan.preview()?;
    let depth = format!(
        "Counted packs were checked by name and length only. Run `backup verify {} --deep --repair` to find and repair damage inside.",
        crate::utils::format::shell_word(name)
    );
    if preview.files == 0 {
        writeln!(out, "Nothing missing that needs your answer.")?;
        writeln!(out, "{depth}")?;
        return Ok(());
    }
    session.show(out, &preview)?;
    writeln!(out, "{depth}")?;
    out.flush()?;
    ensure!(
        answer(preview.files).context("Nothing accepted")?,
        "Nothing accepted."
    );
    session.plan.unchanged(&preview)?;
    session.check_copies(&sites).await?;
    session.plan.require_no_new_failure()?;
    session
        .rescue(&sites, &ids, None::<&mut std::io::Sink>)
        .await?;
    session.plan.accept(catalog, &preview)?;
    session
        .publish(&ids)
        .await
        .context("Loss accepted. Catalog publication still owed; run the backup again.")?;
    writeln!(
        out,
        "Loss accepted and published for {} files.",
        preview.files
    )?;
    Ok(())
}

impl Session<'_> {
    async fn first_search(
        &self,
        name: &str,
        sites: &[Site],
        ids: &[i64],
        out: &mut impl Write,
    ) -> Result<()> {
        let removed = self.plan.record_failures(self.catalog)?;
        let before = ids
            .iter()
            .map(|&id| self.plan.copies(id))
            .collect::<Result<Vec<_>>>()?;
        let result = self.rescue(sites, ids, Some(out)).await;
        let mut changed = false;
        for (site, count) in sites.iter().zip(before) {
            let place = site.place();
            let off = removed.get(&place.dest_id).copied().unwrap_or_default();
            let saved = self
                .plan
                .copies(place.dest_id)?
                .checked_sub(count)
                .context("Copy records changed during search")?;
            changed |= off > 0 || saved > 0;
            writeln!(
                out,
                "{}: pack copies: {off} off record, {saved} saved.",
                place.name
            )?;
        }
        if changed {
            writeln!(
                out,
                "Run `backup verify {} --repair` to supply the remaining copies from the ones saved.",
                crate::utils::format::shell_word(name)
            )?;
        }
        match (result, self.check_detached(name)) {
            (Err(problem), Err(detached)) => Err(problem.context(detached.to_string())),
            (Err(problem), Ok(())) | (Ok(()), Err(problem)) => Err(problem),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    fn show(&self, out: &mut impl Write, preview: &Preview) -> Result<()> {
        let removed = self.plan.removed()?;
        if !removed.is_empty() {
            writeln!(
                out,
                "{} removed destinations were not searched. If you still have one, add it again first.",
                removed.len()
            )?;
            for marker in removed {
                writeln!(out, "  ID {marker}")?;
            }
        }
        self.plan.list(|entry| {
            let what = match (entry.body, entry.attribute) {
                (true, true) => "file and attribute",
                (true, false) => "file",
                (false, true) => "attribute",
                (false, false) => bail!("Missing loss description"),
            };
            writeln!(
                out,
                "Version {}: {} ({} bytes, {what})",
                entry.version,
                escaped_path(&entry.path),
                entry.size
            )?;
            Ok(())
        })?;
        writeln!(
            out,
            "{} files, {} missing chunks ({} bytes).",
            preview.files, preview.chunks, preview.bytes
        )?;
        self.source_warning(out)?;
        writeln!(
            out,
            "Your answer also covers later versions and other files that contain the same lost content, until a good copy is found. If that copy is recorded and lost again, you will be asked again."
        )?;
        Ok(())
    }

    async fn rescue(
        &self,
        sites: &[Site],
        ids: &[i64],
        mut out: Option<&mut impl Write>,
    ) -> Result<()> {
        let result = async {
            let search = Box::pin(verify::search_unlocked(
                self.catalog,
                self.lock.clone(),
                &self.unlocked,
                self.excluded,
            ))
            .await?;
            if let Some(output) = out.as_mut() {
                for site in &search.sites {
                    let count = site
                        .undescribed
                        .map_or_else(|| "unknown".to_string(), |n| n.to_string());
                    writeln!(output, "Searched {}: {count} undescribed packs", site.label)?;
                }
            }
            let needs_source = self.findings(&search, out.as_deref_mut())?;
            drop(search);
            let from_source = if needs_source {
                let places: Vec<_> = sites.iter().map(Site::place).collect();
                Box::pin(self.source(&places)).await?
            } else {
                0
            };
            if let Some(output) = out {
                writeln!(output, "Saved {from_source} chunks from the source.")?;
            }
            Ok(())
        }
        .await;
        // Confirmed rescues survive an unknown answer elsewhere, even if a
        // subsequent pack failed or the person never answers the question.
        if !self.catalog.owed_publication(ids)?.is_empty() {
            let publish = async {
                if result.is_ok() {
                    self.catalog.hold_complete_versions(ids)?;
                }
                self.publish(ids).await
            }
            .await;
            if let Err(err) = publish {
                let why = result
                    .err()
                    .map_or_else(String::new, |e: anyhow::Error| format!("{e:#}. "));
                bail!(
                    "{why}Nothing accepted. Catalog publication still owed; run the backup again: {err:#}"
                );
            }
        }
        result.context("Nothing accepted")
    }

    fn findings(&self, search: &LossSearch, out: Option<&mut impl Write>) -> Result<bool> {
        self.plan.start_sources()?;
        let mut after = 0;
        let mut unknown = 0_u64;
        let mut found = 0_u64;
        let mut gone = false;
        loop {
            let page = search.chunks_after(after)?;
            if page.is_empty() {
                break;
            }
            for (chunk, state) in page {
                after = chunk;
                match state {
                    Finding::Found => found += 1,
                    Finding::Unknown => unknown += 1,
                    Finding::Gone => {
                        gone = true;
                        self.plan.seek(chunk)?;
                    }
                }
            }
        }
        let mut accepted = 0_u64;
        let mut uncertain = 0_u64;
        after = 0;
        loop {
            let page = search.accepted_after(after)?;
            if page.is_empty() {
                break;
            }
            for (chunk, state) in page {
                after = chunk;
                accepted += 1;
                match state {
                    Finding::Found => found += 1,
                    Finding::Unknown | Finding::Gone => {
                        uncertain += u64::from(state == Finding::Unknown);
                        gone = true;
                        self.plan.seek(chunk)?;
                    }
                }
            }
        }
        if let Some(out) = out {
            writeln!(
                out,
                "Found {found} chunks at destinations. Saved {} chunks from destinations.",
                search.saved
            )?;
            if accepted > 0 {
                writeln!(
                    out,
                    "{accepted} chunks already accepted: {uncertain} not known, {} with no pack map.",
                    search.accepted_unmapped
                )?;
            }
        }
        if unknown > 0 || search.save_failure.is_some() {
            let mut reasons = Vec::new();
            if search.unmapped > 0 {
                reasons.push(format!("{} chunks have no pack map", search.unmapped));
            }
            for site in &search.sites {
                let why = site.reason.as_deref().unwrap_or("No confirmed copy here");
                reasons.push(format!("{}: {}", site.label, escaped_text(why)));
            }
            if let Some(why) = &search.save_failure {
                bail!(
                    "Found {found} chunks but saved only {}. Cannot store recovered chunks: {}. Make room or restore write access and run this again before you move any pack file. {}",
                    search.saved,
                    escaped_text(why),
                    reasons.join("; ")
                );
            }
            bail!(
                "Not known for {unknown} chunks. {}. Check the disks, access to pack versions and the catalog's pack records, then try again.",
                reasons.join("; ")
            );
        }
        Ok(gone)
    }
}
