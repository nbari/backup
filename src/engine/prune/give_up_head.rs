//! A decision about one object, never a change to the publication line.
use super::{Outlet, heads, line, preflight};
use crate::{
    db::sqlite::{Destination, SqliteCatalog, format1::given_up_heads::Decision},
    engine::{format1::Destination as Site, lock::CatalogLock, recipients, write::Recorder},
    format1::{
        head::{self, Authority, Operation},
        object_name::{HeadName, TermDirectory},
        text::WriterCredential,
        tree::Generation,
    },
    storage::{BlobStore, Namespace, ObjectKey, Store, s3::canary::Binding},
    utils::format::{escaped_path, escaped_text},
};
use anyhow::{Context, Result, ensure};
use std::{io::Write, sync::Arc};

struct Request<'a> {
    db: &'a SqliteCatalog,
    lock: Arc<CatalogLock>,
    target: &'a str,
    key: HeadName,
}

#[derive(PartialEq, Eq)]
struct Preview {
    marker: [u8; 16],
    floor: (u64, [u8; 32]),
    binding: Option<Binding>,
    history: Option<blake3::Hash>,
    inventory: blake3::Hash,
    packs: blake3::Hash,
    maximum: u64,
    digest: blake3::Hash,
    version: Option<String>,
    reason: &'static str,
    pair: [Witness; 2],
    others: Vec<HeadName>,
}

pub(crate) fn prepare(
    db: &SqliteCatalog,
    lock: &CatalogLock,
    target: &str,
    key: HeadName,
    admin: Option<&std::path::Path>,
) -> Result<()> {
    local_pair(db, target, key)?;
    preflight::configure_admin(lock, admin)
}

type Witness = (u64, [u8; 32]);
pub(super) const RUN_AGAIN: &str = "Run the backup once more, then try again.";

pub(super) fn local_pair(
    db: &SqliteCatalog,
    target: &str,
    key: HeadName,
) -> Result<(Destination, [Witness; 2])> {
    let dest = db
        .destinations()?
        .into_iter()
        .find(|d| d.target == target)
        .context("Use the exact destination on record")?;
    let pair: [Witness; 2] = db.prune_witnesses(dest.id)?.try_into().map_err(|_| {
        anyhow::anyhow!("Two newer acknowledged catalogs are required. {RUN_AGAIN}")
    })?;
    let [latest, _] = pair;
    for (generation, hash) in pair {
        ensure!(
            generation > key.generation.get()
                && db.prune_acknowledged(dest.id, generation, hash)?,
            "Two newer acknowledged catalogs are required. {RUN_AGAIN}"
        );
    }
    ensure!(
        !db.has_pending_publication(dest.id)?,
        "A publication is pending. {RUN_AGAIN}"
    );
    ensure!(
        dest.heads.floor == Some(latest),
        "Need a current destination floor"
    );
    preflight::check_environment(std::slice::from_ref(&dest), |var| std::env::var_os(var))?;
    Ok((dest, pair))
}

pub(crate) async fn execute(
    db: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    phrase: &str,
    target: &str,
    key: HeadName,
    out: &mut impl Write,
    answer: impl FnOnce() -> Result<String>,
) -> Result<()> {
    db.ensure_writer_lock(&lock)?;
    db.check()?;
    let name = db
        .db_path()
        .file_stem()
        .and_then(|s| s.to_str())
        .context("Invalid backup name")?;
    let unlocked = recipients::unlock(db, recipients::parse_phrase(phrase)?, name)?;
    ensure!(unlocked.recipient == 0, "Use the founder's recovery words");
    let request = Request {
        db,
        lock,
        target,
        key,
    };
    let mut budget = 2;
    let before = loop {
        let publish = (budget > 0).then_some(&mut *out as &mut dyn Write);
        if let Some(preview) = Box::pin(request.inspect(publish)).await? {
            break preview;
        }
        budget -= 1;
    };
    let watch = db.head_revision()?;
    let revision = || watch.query_one("PRAGMA data_version", [], |r| r.get::<_, i64>(0));
    let original = revision()?;
    writeln!(
        out,
        "Backup: {name} ({})\nDestination: {} (marker {})\nKey: {key}\nTerm: {}. Highest generation seen: {}. Floor: {}.",
        hex::encode(db.backup_id()?.as_bytes()),
        escaped_text(target),
        hex::encode(before.marker),
        key.directory.term.get(),
        before.maximum,
        before.floor.0
    )?;
    writeln!(
        out,
        "{}. Digest: {}. Length: {}.",
        before.reason,
        before.digest,
        head::HEAD_LEN
    )?;
    if let Some(id) = &before.version {
        writeln!(out, "Version ID: {}", escaped_text(id))?;
    }
    for (generation, digest) in &before.pair {
        writeln!(
            out,
            "Surviving catalog: {generation} ({})",
            hex::encode(digest)
        )?;
    }
    for other in &before.others {
        writeln!(out, "Also needs a decision: {other}")?;
    }
    writeln!(
        out,
        "This catalog will stay, but prune may remove data only it needs.\nIndependent recovery may still see this key but may no longer restore from it."
    )?;
    out.flush()?;
    ensure!(answer()? == format!("{key}\n"), "Nothing given up.");
    ensure!(
        Some(&before) == Box::pin(request.inspect(None)).await?.as_ref() && original == revision()?,
        "Evidence changed. Nothing given up."
    );
    db.format1_writer(&request.lock)?.give_up_head(&Decision {
        marker: before.marker,
        key,
        digest: *before.digest.as_bytes(),
        version: before.version,
        floor: before.floor,
        reason: before.reason.to_owned(),
    })?;
    writeln!(out, "Decision recorded here. No object was removed.")?;
    Ok(())
}

impl Request<'_> {
    // Only the initial inspection may publish. A publication invalidates the whole preview.
    async fn inspect(&self, publish: Option<&mut dyn Write>) -> Result<Option<Preview>> {
        let writer = self.db.prune_writer()?;
        let (dest, pair) = local_pair(self.db, self.target, self.key)?;
        let [floor, older] = pair;
        let marker = dest.ident.context("Destination not enrolled")?;
        let store = preflight::open_store(
            &dest,
            &Namespace::format1(writer.backup()),
            self.lock.s3_admin.get().map(std::path::PathBuf::as_path),
        )?
        .for_owner(rustix::fs::stat(self.db.db_path())?.st_uid)
        .holding(self.lock.clone())
        .pinned()
        .await?;
        let site = Box::pin(line::admitted(&dest, &store, &writer)).await?;
        let mut binding = None;
        let mut history = None;
        if let Store::S3(s3) = &store {
            binding = s3.versioned_binding(dest.retention).await?;
            if binding.is_some() {
                let base = self
                    .db
                    .db_path()
                    .parent()
                    .context("Missing configuration directory")?;
                // A stray can fail history validation and still prove a
                // writer dispute. Inspect it before returning that error.
                history = Some(preflight::history::snapshot(s3, base).await);
            }
        }
        let mut scan = Inventory {
            older: older.0,
            ..Inventory::default()
        };
        let inspection = Inspection {
            request: self,
            dest: &dest,
            store: &store,
            site: &site,
            writer: &writer,
            versioned: binding.is_some(),
        };
        let result = scan.walk(&inspection).await;
        let local = self.db.format1_writer(&self.lock)?;
        let successor = Generation::new(scan.maximum + 1);
        if let Some(term) = scan.dispute {
            let seen = if successor.is_ok() && scan.maximum > 0 {
                Some(Generation::new(scan.maximum)?)
            } else {
                None
            };
            local.block_at(dest.id, term, seen)?;
            anyhow::bail!("Conflicting writer certificate. Recover with the founder's words.")
        }
        let history = history.transpose()?;
        successor?;
        if scan.maximum > 0 {
            local.note_seen_generation(Generation::new(scan.maximum)?)?;
        }
        result?;
        let (digest, version, reason) = scan
            .found
            .with_context(|| format!("Head not found: {}", self.key))?;
        ensure!(scan.maximum == floor.0, "Need a current destination floor");
        let selected = Box::pin(site.newest(Authority::Writer(&writer), Operation::Strict))
            .await?
            .context("Missing newest catalog")?;
        ensure!(
            *blake3::hash(selected.bytes()).as_bytes() == floor.1,
            "Destination is behind or changed"
        );
        let Some(packs) = self.prove(&inspection, &scan.survivors, publish).await? else {
            return Ok(None);
        };
        Ok(Some(Preview {
            packs,
            marker,
            floor,
            binding,
            history,
            inventory: scan.digest.finalize(),
            maximum: scan.maximum,
            digest,
            version,
            reason,
            pair,
            others: scan.others,
        }))
    }

    async fn prove(
        &self,
        inspection: &Inspection<'_>,
        survivors: &[line::Head],
        publish: Option<&mut dyn Write>,
    ) -> Result<Option<blake3::Hash>> {
        let dest = inspection.dest;
        let base = self
            .db
            .db_path()
            .parent()
            .context("Missing catalog directory")?;
        let (mut dir, scratch) = crate::engine::scratch::scratch(base)?;
        dir.remove_on_drop = true;
        let ctx = super::Context {
            now: jiff::Timestamp::now(),
            prior: None,
            turned_away: super::TurnedAway::default(),
            recorder: &Recorder::new(self.db.clone(), self.lock.clone()),
            config_dir: base,
            name: self
                .db
                .db_path()
                .file_stem()
                .and_then(|s| s.to_str())
                .context("Invalid backup name")?,
            key: inspection.writer,
            scratch: &scratch,
        };
        let at = Outlet {
            dest_id: dest.id,
            name: self.target,
            store: inspection.store,
            ident: dest.ident.context("Missing marker")?,
            seen: dest.heads.floor.context("Missing floor")?.0,
        };
        let (packs, needed) = Box::pin(heads::check_survivors(
            &ctx,
            &at,
            inspection.site,
            self.db,
            survivors,
        ))
        .await?;
        let barrier = !self.db.prune_barrier_met(dest.id)?;
        if !needed && !barrier {
            return Ok(Some(packs));
        }
        let out = publish.context("Two current covering catalogs are required")?;
        if barrier {
            super::live::barrier_at(&ctx, &at).await?;
        }
        for other in self.db.destinations()? {
            if other.id != dest.id {
                ctx.turned_away
                    .add(other.id, "Not the selected destination");
            }
        }
        self.lock.create_proofs.keep_staging.get_or_init(|| ());
        writeln!(out, "Publishing one more catalog first.")?;
        out.flush()?;
        let result = Box::pin(ctx.publish(true)).await?;
        if let Some((_, reason)) = result.troubles.first() {
            anyhow::bail!("Cannot publish another catalog: {reason}");
        }
        ensure!(result.reached == [dest.id], "New catalog not acknowledged");
        Ok(None)
    }
}

#[derive(Default)]
struct Inventory {
    others: Vec<HeadName>,
    older: u64,
    digest: blake3::Hasher,
    maximum: u64,
    dispute: Option<crate::format1::tree::Term>,
    found: Option<(blake3::Hash, Option<String>, &'static str)>,
    survivors: Vec<line::Head>,
    terms: std::collections::BTreeMap<crate::format1::tree::Term, blake3::Hash>,
}

struct Inspection<'a> {
    request: &'a Request<'a>,
    dest: &'a Destination,
    store: &'a Store,
    site: &'a Site,
    writer: &'a WriterCredential,
    versioned: bool,
}

impl Inventory {
    async fn walk(&mut self, at: &Inspection<'_>) -> Result<()> {
        let store = at.store;
        let mut problem = None;
        let mut decisions: std::collections::BTreeMap<_, _> = at
            .request
            .db
            .given_up_heads()?
            .into_iter()
            .filter(|d| Some(d.marker) == at.dest.ident)
            .map(|d| (d.key.to_string(), d))
            .collect();
        let directories = store.format1_entries("heads", None, 1025).await?;
        ensure!(directories.len() <= 1024, "Too many head directories");
        for dir in directories {
            if !dir.directory && !dir.unreadable {
                if let Err(e) = self.stray(at, &dir.path).await {
                    problem.get_or_insert(e);
                }
                continue;
            }
            if dir.unreadable || TermDirectory::parse(&dir.path).is_err() {
                problem.get_or_insert_with(|| {
                    anyhow::anyhow!(
                        "Cannot judge head directory {}",
                        escaped_path(std::path::Path::new(&dir.path))
                    )
                });
                continue;
            }
            self.digest.update(dir.path.as_bytes());
            let mut cursor = None;
            loop {
                let page = store
                    .format1_entries(&dir.path, cursor.as_ref(), 128)
                    .await
                    .with_context(|| {
                        format!(
                            "Cannot list {}",
                            escaped_path(std::path::Path::new(&dir.path))
                        )
                    })?;
                for entry in &page {
                    if entry.directory || entry.unreadable {
                        problem.get_or_insert_with(|| {
                            anyhow::anyhow!(
                                "Cannot judge head {}",
                                escaped_path(std::path::Path::new(&entry.path))
                            )
                        });
                        continue;
                    }
                    let Ok(name) = HeadName::parse(&entry.path) else {
                        if let Err(e) = self.stray(at, &entry.path).await {
                            problem.get_or_insert(e);
                        }
                        continue;
                    };
                    let decision = decisions.remove(&entry.path);
                    self.digest.update(entry.path.as_bytes());
                    let result = Box::pin(self.observe(at, name, decision.as_ref())).await;
                    if let Err(e) = result {
                        problem.get_or_insert(
                            e.context(escaped_path(std::path::Path::new(&entry.path))),
                        );
                    }
                }
                if page.len() < 128 {
                    break;
                }
                cursor = page.into_iter().last();
            }
        }
        problem.map_or(Ok(()), Err)?;
        line::all_gone(store, decisions.values()).await
    }

    async fn stray(&mut self, at: &Inspection<'_>, path: &str) -> Result<()> {
        self.digest.update(path.as_bytes());
        let found = Box::pin(line::read(
            at.request.db,
            at.dest,
            at.store,
            path,
            at.site.marker(),
            at.writer,
        ))
        .await
        .inspect_err(|e| self.dispute = self.dispute.max(line::disputed_term(e)))
        .with_context(|| escaped_path(std::path::Path::new(path)))?;
        ensure!(
            found.is_none(),
            "Unexpected head at {}",
            escaped_path(std::path::Path::new(path))
        );
        Ok(())
    }

    async fn observe(
        &mut self,
        at: &Inspection<'_>,
        name: HeadName,
        decision: Option<&Decision>,
    ) -> Result<()> {
        let (request, site, writer) = (at.request, at.site, at.writer);
        let old = name.generation.get() < self.older;
        let ignore_invalid = old && name != request.key;
        let key = ObjectKey::Format1Head(name.into());
        let qualified = at.versioned && (name == request.key || decision.is_some());
        let Wire {
            bytes,
            version,
            unreadable,
            tag,
        } = match wire(at.store, &key, qualified).await {
            Err(e) if ignore_invalid && e.is::<crate::storage::OtherLength>() => {
                let length = at.store.head(&key).await?.context("Head disappeared")?.size;
                ensure!(length != head::HEAD_LEN as u64, "Head length changed");
                self.digest.update(&length.to_le_bytes());
                return Ok(());
            }
            result => result?,
        };
        let path = name.to_string();
        let digest = blake3::hash(&bytes);
        self.digest
            .update(digest.as_bytes())
            .update(&[u8::from(unreadable)]);
        let inspected = head::inspect(
            &bytes,
            &path,
            site.marker(),
            Authority::Writer(writer),
            Operation::Strict,
        );
        if ignore_invalid && !unreadable && inspected.certificate.is_err() {
            ensure!(
                at.store
                    .confirms_other(&key, head::HEAD_LEN as u64, tag)
                    .await?,
                "Cannot confirm the bytes at {path}"
            );
            return Ok(());
        }
        let cert = inspected.certificate?;
        if inspected.admission.is_ok() {
            self.maximum = self.maximum.max(name.generation.get());
        }
        if cert.term() > writer.term()
            || (cert.term() == writer.term()
                && cert.description_digest() != writer.certificate().description_digest())
        {
            self.dispute = self.dispute.max(Some(cert.term()));
        }
        ensure!(
            self.terms
                .insert(cert.term(), cert.description_digest())
                .is_none_or(|old| old == cert.description_digest()),
            "Conflicting writer certificates"
        );
        let outside = cert.term() < writer.term()
            && name.generation >= writer.certificate().first_generation();
        let damaged = inspected
            .admission
            .and_then(head::Admission::require_clean)
            .is_err();
        if name == request.key || (old && (damaged || outside || unreadable)) {
            ensure!(
                TermDirectory::new(cert.term(), cert.salt()) == name.directory
                    && name.generation >= cert.first_generation(),
                "Certificate does not match the key"
            );
            if name != request.key {
                if let Some(d) = decision {
                    if line::matches_decision(d, at.dest, &bytes, version.as_deref())? {
                        return Ok(());
                    }
                    if let Some(id) = version {
                        self.digest.update(blake3::hash(id.as_bytes()).as_bytes());
                    }
                }
                ensure!(!unreadable, "Cannot read another head");
                self.others.push(name);
                return Ok(());
            }
            self.maximum = self.maximum.max(name.generation.get());
            let reason = reason(unreadable, damaged, outside)?;
            self.found = Some((digest, version, reason));
        } else {
            self.recorded(at, &bytes, &path)?;
        }
        Ok(())
    }

    fn recorded(&mut self, at: &Inspection<'_>, bytes: &[u8], path: &str) -> Result<()> {
        let db = at.request.db;
        let h = line::judge(Some(db), bytes, path, at.site.marker(), at.writer)?
            .context("Another damaged catalog")?;
        line::check_recorded(db, at.dest.id, &h)?;
        if h.name.generation.get() >= self.older {
            ensure!(
                self.survivors.len() < 2,
                "Unexpected catalog between the two newest acknowledgments"
            );
            self.survivors.push(h);
        }
        Ok(())
    }
}

fn reason(unreadable: bool, damaged: bool, outside: bool) -> Result<&'static str> {
    match (unreadable, damaged, outside) {
        (true, true, _) => Ok("Current catalog unreadable; stored version damaged"),
        (true, false, _) => {
            Ok("Current catalog unreadable; its stored version is intact; check access first")
        }
        (false, true, _) => Ok("Damaged certified catalog"),
        (false, false, true) => Ok("Catalog outside the adopted line"),
        (false, false, false) => anyhow::bail!("This catalog authenticates and is readable"),
    }
}

struct Wire {
    bytes: Vec<u8>,
    version: Option<String>,
    unreadable: bool,
    tag: Option<String>,
}

async fn wire(store: &Store, key: &ObjectKey, versioned: bool) -> Result<Wire> {
    let current = match store
        .get_whole_tagged_into(key, head::HEAD_LEN as u64, Vec::new())
        .await
    {
        Err(error) if error.is::<crate::storage::OtherLength>() => return Err(error),
        result => result,
    };
    if let Store::S3(s3) = store
        && versioned
    {
        let version = s3
            .archive_version(key)
            .await?
            .context("Missing head version")?;
        let bytes = s3
            .check_version_bytes(&version, head::HEAD_LEN)
            .await?
            .context("Missing version bytes")?;
        let unreadable = current.is_err();
        let tag = if let Ok((now, tag)) = current {
            ensure!(now == bytes, "Current and immutable head differ");
            tag
        } else {
            None
        };
        return Ok(Wire {
            bytes,
            version: Some(version.id),
            unreadable,
            tag,
        });
    }
    let (bytes, tag) = current?;
    Ok(Wire {
        bytes,
        tag,
        version: None,
        unreadable: false,
    })
}
