use super::*;
use crate::{
    engine::{
        prune::{
            Context as PruneContext,
            fault::{HOOK, Point},
            live::{Prune, Summary, scratch_directory},
        },
        write::Recorder,
    },
    storage::{
        retention::Clock,
        s3::mock::{State, etag},
        spool::Scratch,
    },
};

const OLD: &str = "2001-01-01T00:00:00Z";

mod archive;
mod inventory;
mod recheck;
mod rollback;

fn data(key: &str, bytes: &[u8], latest: bool) -> String {
    format!(
        "<Version><Key>{key}</Key><VersionId>original</VersionId><IsLatest>{latest}</IsLatest>\
        <LastModified>{OLD}</LastModified><Size>{}</Size><ETag>{}</ETag></Version>",
        bytes.len(),
        etag(bytes)
    )
}

fn marker(key: &str, id: &str, latest: bool) -> String {
    format!(
        "<DeleteMarker><Key>{key}</Key><VersionId>{id}</VersionId><IsLatest>{latest}</IsLatest>\
        <LastModified>{OLD}</LastModified></DeleteMarker>"
    )
}

fn page(prefix: &str, entries: &str) -> Answer {
    Reply::new(200)
        .body(format!(
            "<ListVersionsResult><Name>bucket</Name><Prefix>{prefix}</Prefix>\
        <KeyMarker/><VersionIdMarker/><IsTruncated>false</IsTruncated><MaxKeys>1000</MaxKeys>\
        {entries}</ListVersionsResult>"
        ))
        .into()
}

fn aged(r: &Request, state: &mut State) -> Option<Answer> {
    listed_at(r, state, OLD)
}

fn listed_at(r: &Request, state: &mut State, modified: &str) -> Option<Answer> {
    if !r.query.contains_key("list-type") {
        return None;
    }
    let mut reply = state.answer(r);
    reply.body = String::from_utf8(reply.body)
        .ok()?
        .replace("2026-12-01T00:00:00.000Z", modified)
        .into_bytes();
    Some(reply.into())
}

fn bucket(fx: &Fixture, mut history: impl FnMut(&mut State, &str) -> String + Send + 'static) {
    let signer = format!("admin-{}", fx.prefix);
    let heads = format!("{}/{}/heads/", fx.prefix, fx.namespace);
    shared().0.add_hook(move |r, state| {
        if !signed_by(r, &signer) {
            return None;
        }
        if r.key.ends_with(".canary")
            || r.query.contains_key("versioning")
            || r.query
                .get("prefix")
                .is_some_and(|p| p.ends_with(".canary"))
        {
            return qualified::tests::versioned(r, state).map(Answer::from);
        }
        if r.query.contains_key("versions") {
            if r.query.get("prefix") != Some(&heads) {
                return Some(Reply::error(400, "InvalidRequest").into());
            }
            return Some(page(&heads, &history(state, &heads)));
        }
        aged(r, state)
    });
}

fn enabled() -> Answer {
    Reply::new(200)
        .body("<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
        .into()
}

fn current(state: &State, prefix: &str) -> String {
    state
        .objects
        .iter()
        .filter(|(key, _)| key.starts_with(prefix))
        .map(|(key, bytes)| data(key, bytes, true))
        .collect()
}

fn retiring(fx: &Fixture) -> Result<Vec<(i64, String)>> {
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    let mut q = db.prepare(
        "SELECT dest_id, lower(hex(hash)) FROM PackCopies JOIN Packs USING(pack_id)
        WHERE state = 'retiring' ORDER BY dest_id, pack_id",
    )?;
    Ok(q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

async fn stopped(fx: &Fixture, after_heads: bool) -> Result<()> {
    let barriers = AtomicUsize::new(0);
    let stop = move |point| {
        let done = if after_heads {
            point == Point::AfterHeads
        } else {
            point == Point::BarrierAcknowledged && barriers.fetch_add(1, Ordering::Relaxed) == 1
        };
        ensure!(!done, "stopped at retirement");
        Ok(())
    };
    let (result, _) = HOOK.scope(Box::new(stop), fx.prune(None, 1)).await?;
    ensure!(
        result.is_err_and(|e| e.to_string().contains("stopped at retirement")),
        "missed stop"
    );
    Ok(())
}

async fn resume(fx: &Fixture, change: impl FnOnce(&mut Outlet<'_>)) -> Result<Summary> {
    pass(fx, change, ActionAt::Clean, Arc::new(SystemTime::now)).await
}

enum ActionAt {
    Clean,
    Mark,
    Abandon(i64),
}

async fn pass(
    fx: &Fixture,
    change: impl FnOnce(&mut Outlet<'_>),
    action: ActionAt,
    clock: Clock,
) -> Result<Summary> {
    use crate::engine::prune::{
        RepackLimits, Request, Retention,
        delete::{Qualified, Reproof},
    };
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let catalog = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let admin = fx.config.join(format!("admin-{}.yml", fx.prefix));
    if !admin.try_exists()? {
        fx.admin()?;
    }
    let mut entries = Vec::new();
    let key = Arc::new(catalog.prune_writer()?);
    for dest in catalog.destinations()? {
        let store = open_store(
            &dest,
            &fx.namespace,
            (dest.target == fx.target).then_some(&admin),
        )?;
        let store = crate::engine::prune::line::fence(&catalog, &dest, &store, &key).await?;
        let tip = dest.heads.floor.map(|p| p.0);
        entries.push((dest.clone(), dest.label(), store, tip));
    }
    let sites = Admitted {
        refused: Vec::new(),
        versioned: BTreeSet::new(),
        catalog: catalog.clone(),
        key,
        entries,
    };
    let directory = scratch_directory(&fx.config)?;
    let (gate, report) = qualified::prove(&sites, &fx.staging(), directory.path(), &clock).await?;
    for (label, outcome) in report {
        ensure!(
            outcome? == qualified::Outcome::Proved,
            "canary waiting at {label}"
        );
    }
    let mut outlets = sites.outlets()?;
    change(
        outlets
            .iter_mut()
            .find(|at| at.name == fx.target)
            .context("missing S3 outlet")?,
    );
    let publisher = PruneContext {
        now: gate.now()?,
        prior: None,
        turned_away: crate::engine::prune::TurnedAway::default(),
        recorder: &Recorder::new(catalog.clone(), lock),
        config_dir: &fx.config,
        name: "t",
        key: &sites.key,
        scratch: &Scratch::ready(directory.path())?,
    };
    let listing = crate::db::sqlite::PackListing::new(&catalog, directory.path())?;
    let mut prune = Prune::new(&publisher, &outlets, &catalog, &listing);
    match action {
        ActionAt::Clean => {
            prune
                .clean_once(&Vec::new(), &Vec::new(), Some(&gate))
                .await?;
        }
        ActionAt::Mark => {
            let request = Request {
                config: &fx.config,
                name: "t",
                admin: None,
                deep: false,
                allow_large: None,
                policy: &Retention {
                    last: 1,
                    ..Default::default()
                },
                limits: RepackLimits::default(),
            };
            prune
                .execute(&request, gate.now()?, &mut |_| Ok(()), None, Some(&gate))
                .await?;
        }
        ActionAt::Abandon(attempt) => {
            let at = outlets
                .iter()
                .find(|at| at.name == fx.target)
                .context("missing destination")?;
            Qualified::new(&catalog, &publisher, at, Some(&gate))?
                .context("not versioned")?
                .abandon(attempt, Reproof::Ready)
                .await?;
        }
    }
    Ok(prune.summary)
}
