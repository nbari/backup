use super::{
    PlaceFor, Staging,
    publication::{Found, Phrase},
};
use crate::{
    db::sqlite::{
        Destination, discard_retiring_copies, format1::install_certificate, images::open_staged,
        rebind_source, record_catalog_pieces,
    },
    format1::{
        hpke::{Member, Role},
        kem::RecipientKey,
        random,
        sign::CertifiedTerm,
        text::WriterCredential,
        tree::{Epoch, Generation, Term},
    },
    utils::hash::BlobDigest,
};
use anyhow::{Context as _, Result, ensure};
use rusqlite::{Connection, params};
use std::path::Path;

pub use crate::db::sqlite::Rebound;

fn open(path: &Path) -> Result<Connection> {
    let db = open_staged(path)?;
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON")?;
    Ok(db)
}

pub(super) fn source(
    path: &Path,
    found: &Found,
    source: &Destination,
    at: &str,
    aliases: &[String],
    pieces: &[BlobDigest],
) -> Result<Rebound> {
    let selected = found.head.selected(found.dest.marker())?;
    let admitted = selected.admitted();
    let binding = admitted.binding();
    let publication = admitted.publication();
    let gen_num = i64::try_from(binding.generation.get())?;
    let hash = blake3::hash(found.head.bytes());
    let manifest = admitted.manifest_extent();
    let mut db = open(path)?;
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO Config(name,value) VALUES(?,?)",
        params![
            crate::db::sqlite::RECOVERED_VERSION,
            publication.version.to_string()
        ],
    )?;
    tx.execute("INSERT INTO Format1Publications(gen,term,term_salt,epoch,parent,published_at,latest_version,image_commitment,acknowledged)
        VALUES(?,?,?,?,?,unixepoch(),?,?,1)",params![gen_num,binding.term.get(),admitted.term_salt().as_bytes(),binding.epoch.get(),
        publication.parent.unwrap_or(blake3::Hash::from_bytes([0;32])).as_bytes(),i64::try_from(publication.version)?,publication.commitment.as_bytes()])?;
    let (dest, rebound) = rebind_source(&tx, &found.ident, at, aliases)?;
    ensure!(
        dest == source.id,
        "Recovered destination does not match the marker"
    );
    ensure!(
        source
            .heads
            .floor
            .is_none_or(|(floor, prior)| floor < found.generation
                || (floor == found.generation && prior == *hash.as_bytes())),
        "Selected head conflicts with its archived destination floor"
    );
    tx.execute("UPDATE Destinations SET floor_gen=?,floor_head=?,term_seen=max(term_seen,?) WHERE dest_id=?",
        params![gen_num,hash.as_bytes(),binding.term.get(),dest])?;
    tx.execute("INSERT INTO Format1PublicationHeads(dest_id,gen,head_hash,manifest_hash,manifest_len,state,sent)
        VALUES(?,?,?,?,?,'adopted',1)",params![dest,gen_num,hash.as_bytes(),manifest.hash().as_bytes(),i64::try_from(manifest.length())?])?;
    tx.execute("INSERT INTO CatalogObjects(dest_id,kind,hash,len,first_gen,last_gen) VALUES(?1,'manifest',?2,?3,?4,?4)",
        params![dest,manifest.hash().as_bytes(),i64::try_from(manifest.length())?,gen_num])?;
    record_catalog_pieces(&tx, dest, gen_num, pieces.iter().copied().map(Ok))?;
    // The image names a person being removed, not the epoch that did it: that
    // is at most the one of this publication. The row stays, without a slot or
    // a wrap, until every attached destination has acknowledged this epoch.
    tx.execute(
        "INSERT INTO Format1Removals(recipient_id,epoch)
         SELECT recipient_id,?1 FROM Recipients WHERE state='removing'",
        [binding.epoch.get()],
    )?;
    discard_retiring_copies(&tx)?;
    tx.commit()?;
    Ok(rebound)
}

pub(super) type Keep = Option<fn(&str) -> Result<bool>>;

pub(super) struct Person {
    id: i64,
    key: RecipientKey,
    role: Role,
    name: Option<String>,
    added: i64,
}

pub(super) fn people(path: &Path, keep: Keep) -> Result<(Vec<Person>, Vec<String>)> {
    let db = open(path)?;
    let mut q = db.prepare(
        "SELECT recipient_id,public_key,role,name,added_at FROM Recipients
        WHERE recipient_id!=0 AND state='active' ORDER BY recipient_id",
    )?;
    let mut rows = q.query([])?;
    let mut kept = Vec::new();
    let mut descriptions = Vec::new();
    while let Some(row) = rows.next()? {
        let key = RecipientKey::parse(row.get_ref(1)?.as_blob()?)?;
        let role = match row.get::<_, u8>(2)? {
            1 => Role::CoOwner,
            2 => Role::Reader,
            _ => anyhow::bail!("Invalid recipient role"),
        };
        let p = Person {
            id: row.get(0)?,
            key,
            role,
            name: row.get(3)?,
            added: row.get(4)?,
        };
        let description = format!(
            "{:?} {}, added {}, fingerprint {}",
            p.role,
            crate::utils::format::escaped_text(p.name.as_deref().unwrap_or("(unnamed)")),
            p.added,
            p.key.fingerprint()
        );
        let retain = match keep {
            Some(decide) => decide(&description)?,
            // The library caller explicitly confirms Trusted.people in the
            // required callback even when the catalog code was exact. The
            // CLI always supplies its separate per-person terminal decision.
            None => true,
        };
        if retain {
            descriptions.push(description);
            kept.push(p);
        }
    }
    Ok((kept, descriptions))
}

pub(super) struct Floor {
    pub dest: i64,
    pub term: Term,
    pub generation: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Grant<'a> {
    pub floors: &'a [Floor],
    pub newest: u64,
    pub cert: &'a CertifiedTerm,
    pub term: Term,
    pub epoch: Epoch,
    pub next: Generation,
    pub selected_epoch: Epoch,
}

/// A co-owner goes on only in the newest term and epoch seen anywhere.
pub(super) fn co_owner_goes_on(
    writer: &WriterCredential,
    selected: Epoch,
    (term, epoch): (Term, Epoch),
) -> Result<()> {
    ensure!(
        writer.term() == term && selected == epoch,
        "A newer term or epoch was seen; ask the founder to recover"
    );
    Ok(())
}

pub(super) fn writer(
    path: &Path,
    words: &Phrase,
    member: Option<Member>,
    grant: Grant<'_>,
    people: &[Person],
) -> Result<Option<WriterCredential>> {
    let mut db = open(path)?;
    let tx = db.transaction()?;
    let (writer, epoch) = match words {
        Phrase::Browse(_) => anyhow::bail!("A browse credential cannot be installed"),
        Phrase::Founder(founder) => {
            let epoch = grant.epoch.next()?;
            let writer =
                founder.issue_writer(grant.term.next()?, random::term_salt()?, grant.next)?;
            grant_people(&tx, &writer, epoch, people)?;
            (Some(writer), epoch)
        }
        Phrase::Recipient(_, _) => {
            // Revoking a co-owner requires a new term. Revoking a reader
            // requires only the next epoch of the existing writer.
            let active: i64 = tx.query_one(
                "SELECT count(*) FROM Recipients WHERE state='active' AND recipient_id!=0",
                [],
                |r| r.get(0),
            )?;
            let dropped = usize::try_from(active)? != people.len();
            let member = member.context("The arriving recipient has no active grant")?;
            match member {
                Member::CoOwner(writer) => {
                    co_owner_goes_on(&writer, grant.selected_epoch, (grant.term, grant.epoch))?;
                    let epoch = if dropped {
                        let owners: i64 = tx.query_one(
                            "SELECT count(*) FROM Recipients WHERE role=1 AND state='active'",
                            [],
                            |r| r.get(0),
                        )?;
                        ensure!(
                            usize::try_from(owners)?
                                == people.iter().filter(|p| p.role == Role::CoOwner).count(),
                            "Only the founder can remove a co-owner by starting a fresh term"
                        );
                        let epoch = grant.selected_epoch.next()?;
                        grant_people(&tx, &writer, epoch, people)?;
                        epoch
                    } else {
                        grant.selected_epoch
                    };
                    (Some(*writer), epoch)
                }
                Member::Reader(_) => {
                    ensure!(
                        !dropped,
                        "A reader cannot change the recipients of a backup"
                    );
                    (None, grant.selected_epoch)
                }
            }
        }
    };
    let cert = writer
        .as_ref()
        .map_or(grant.cert, WriterCredential::certificate);
    install_certificate(&tx, cert, epoch)?;
    let mut high = grant.newest;
    for floor in grant.floors {
        high = high.max(floor.generation);
        tx.execute(
            "UPDATE Destinations SET term_seen=max(term_seen,?1) WHERE dest_id=?2",
            params![floor.term.get(), floor.dest],
        )?;
        // A witnessed head is evidence of the term and generation in use,
        // not a floor: its manifest and coverage are not on record here
        // (format 7.9 applies only witness evidence the writer holds).
    }
    tx.execute(
        "UPDATE Format1State SET seen_gen=max(seen_gen,?) WHERE one=1",
        [i64::try_from(high)?],
    )?;

    tx.commit()?;
    Ok(writer)
}

fn grant_people(
    tx: &rusqlite::Transaction<'_>,
    writer: &WriterCredential,
    epoch: Epoch,
    people: &[Person],
) -> Result<()> {
    tx.execute_batch(
        "CREATE TEMP TABLE KeptRecipient(id INTEGER PRIMARY KEY);
                INSERT INTO KeptRecipient VALUES(0)",
    )?;
    for p in people {
        tx.execute("INSERT INTO KeptRecipient VALUES(?)", [p.id])?;
        let slot = writer.seal_slot(&p.key, p.role, epoch)?;
        tx.execute(
            "UPDATE Recipients SET slot=? WHERE recipient_id=?",
            params![slot.as_bytes(), p.id],
        )?;
    }
    tx.execute_batch(
        "DELETE FROM SessionWraps WHERE recipient_id NOT IN KeptRecipient;
                DELETE FROM Recipients WHERE recipient_id NOT IN KeptRecipient",
    )?;
    Ok(())
}

pub(super) fn install(
    staging: &Staging,
    path: &Path,
    writer: Option<WriterCredential>,
) -> Result<()> {
    let dir = crate::engine::format1::image_directory(path);
    crate::db::sqlite::images::discard_displaced(&dir)?;
    super::put_in_place(staging, path, writer, PlaceFor::Recover)
}
