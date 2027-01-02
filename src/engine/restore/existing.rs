//! What a restore finds where it puts the files of a content: in place when
//! it already is the file this restore would have made there, left alone
//! when it is anything else. Nothing that is there is changed.
//!
//! What has the name of a file is the file only when it is a regular file
//! of the length on record, with the owner, group, mode and time a restore
//! gives it, and as many names as its set of names (hard links) on record
//! has that lead to it (one for a file of no set); it is then read, again if it changes meanwhile,
//! from a descriptor opened without following a link, and checked by the
//! keyed digest a staged file passes before it is published. A restore gives
//! a file its attributes before it puts it in place, so a file a restore
//! that was stopped put in place passes. The first name found to be the file
//! stands in for the destinations for its file body. A stored attribute
//! whose keyed identity matches the native value also needs no pack read. Each name
//! that is missing is given it, as another name of that file where its set
//! has it, or as a copy that is checked again.

use super::{
    ContentOutcome, Context, Placed, Stage, check_content, copy_content, discarded,
    linked_to_one_of,
    metadata::{InodeMetadata, Problems, link_metadata},
    output::{Examined, Existing, Inode},
    place_of, publish, stage, unavailable,
};
use crate::db::sqlite::RestoreEntry;
use anyhow::{Context as _, Result};
use std::{collections::HashMap, os::fd::AsFd as _, sync::Arc};

/// What the names of one content found where they go.
pub(super) enum Met {
    /// The content is to be fetched: a name of it is missing, and none is
    /// the file.
    Fetch,
    /// Nothing is to be fetched: each name is told, a name being the file
    /// and the others given it, or every name being taken.
    Told(ContentOutcome),
}

/// What one name was found to be.
enum Look {
    /// Nothing has its place.
    Missing,
    /// The file on record; `linked`: another name of its set was found to be
    /// that very file.
    File {
        existing: Arc<Existing>,
        linked: bool,
        problems: Problems,
    },
    /// Something else, which is left alone.
    Other,
}

/// What was found of the names of one content.
#[derive(Default)]
struct Seen {
    /// The files found to be the content, by what they are, each with the
    /// set of names (hard links) of the name it was found under.
    files: HashMap<Inode, Option<LinkKey>>,
    /// For each set of names looked at, which of its names (by their place
    /// among the names of the content) lead to each file: found once for the
    /// whole set.
    sets: HashMap<LinkKey, HashMap<Inode, Vec<usize>>>,
}

type LinkKey = (i64, InodeMetadata);

fn link_key(context: &Context<'_>, entry: &RestoreEntry) -> Option<LinkKey> {
    Some((
        entry.link_group?,
        link_metadata(entry, context.output.flags.system),
    ))
}

impl Seen {
    /// Whether a file with `links` names at the place of `entry`, which is
    /// `inode`, has the names a restore gives it: those of its set among
    /// `names` that lead to it, or one for a name of no set. Only the names
    /// this restore selected count: a name of a set restored again on its
    /// own, while its other names are in place from a restore of more, has
    /// more names than these, and is told as existing. Its other names on
    /// record are not looked up.
    ///
    /// The names found at an earlier look are looked up again: one moved away
    /// since does not count, as the file then has a name that is not of the
    /// set. One that came since is not known, and the file is left alone. A
    /// file that lacks names is not looked up again for each of them.
    fn has_its_names(
        &mut self,
        context: &Context<'_>,
        names: &[RestoreEntry],
        entry: &RestoreEntry,
        inode: Inode,
        links: i128,
    ) -> bool {
        let Some(group) = link_key(context, entry) else {
            return links == 1;
        };
        // One that cannot be looked at leads to nothing known.
        let leads_to = |name: &RestoreEntry| {
            #[cfg(test)]
            LOOKED_UP.with(|count| count.set(count.get() + 1));
            place_of(context, &name.path)
                .and_then(|place| context.output.inode_at(&place))
                .ok()
                .flatten()
        };
        let all = |found: &[usize]| i128::try_from(found.len()) == Ok(links);
        if let Some(found) = self.sets.get_mut(&group) {
            let Some(found) = found.get_mut(&inode).filter(|found| all(found)) else {
                return false;
            };
            found.retain(|&index| {
                names
                    .get(index)
                    .is_some_and(|name| leads_to(name) == Some(inode))
            });
            return all(found);
        }
        let mut found: HashMap<Inode, Vec<usize>> = HashMap::new();
        for (index, name) in names.iter().enumerate() {
            if link_key(context, name) == Some(group)
                && let Some(at) = leads_to(name)
            {
                found.entry(at).or_default().push(index);
            }
        }
        let here = found.get(&inode).is_some_and(|found| all(found));
        self.sets.insert(group, found);
        here
    }

    /// Count the names of the set of `entry` anew at the next look.
    fn count_anew(&mut self, context: &Context<'_>, entry: &RestoreEntry) {
        if let Some(group) = link_key(context, entry) {
            self.sets.remove(&group);
        }
    }

    /// Take `inode`, which has other bytes, for none of the set of `entry`:
    /// it is not read again under its other names.
    fn is_another(&mut self, context: &Context<'_>, entry: &RestoreEntry, inode: Inode) {
        if let Some(found) = link_key(context, entry).and_then(|group| self.sets.get_mut(&group)) {
            found.remove(&inode);
        }
    }
}

/// Find what has the place of each of `names`, the names of one content in
/// the order of the restore, before anything is fetched for it. With
/// `overwrite`, whatever is there is replaced: only a name that is not to
/// be taken is told.
pub(super) async fn met(context: &Context<'_>, names: &[RestoreEntry]) -> Met {
    if context.output.overwrites() {
        let mut takes = false;
        for entry in names {
            if let Ok(place) = place_of(context, &entry.path) {
                takes |= matches!(context.output.is_taken(&place), Ok(false));
            }
        }
        return if takes {
            Met::Fetch
        } else {
            Met::Told(unavailable(context, names, "no file could take this content", false).await)
        };
    }
    let mut seen = Seen::default();
    let mut told = ContentOutcome::default();
    let mut missing = Vec::new();
    for (index, entry) in names.iter().enumerate() {
        match look(context, names, entry, &mut seen, &mut told).await {
            Ok(Look::File {
                existing, problems, ..
            }) => {
                let found = Found {
                    names,
                    seed: index,
                    existing,
                    problems,
                    missing: &missing,
                };
                return Met::Told(found.complete(context, seen, told).await);
            }
            Ok(Look::Missing) => missing.push(index),
            Ok(Look::Other) => told.existing.push(entry.path.clone()),
            Err(err) => told.failed.push((entry.path.clone(), format!("{err:#}"))),
        }
    }
    // The fetch tells again what has the names that are not missing.
    if missing.is_empty() {
        Met::Told(told)
    } else {
        Met::Fetch
    }
}

#[cfg(test)]
tokio::task_local! {
    /// Once a file was read, before anything is made of what was read.
    pub(super) static AFTER_READ: Box<dyn Fn() -> Result<()> + Send + Sync>;
}

#[cfg(test)]
thread_local! {
    /// How many names of sets were looked up.
    pub(super) static LOOKED_UP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The looks at a file that changes while it is read. UFS moves the change
/// time of a file by itself, a while after a stopped restore put it in place.
const LOOKS: usize = 3;

/// What has the place of `entry`, one of `names`.
async fn look(
    context: &Context<'_>,
    names: &[RestoreEntry],
    entry: &RestoreEntry,
    seen: &mut Seen,
    outcome: &mut ContentOutcome,
) -> Result<Look> {
    for _ in 0..LOOKS {
        if let Some(found) = look_once(context, names, entry, seen, outcome).await? {
            return Ok(found);
        }
    }
    Ok(Look::Other)
}

/// One look. A file as a restore leaves it is compared with its content,
/// unless it is a file found to be it under another name. None for one that
/// changed while it was read.
async fn look_once(
    context: &Context<'_>,
    names: &[RestoreEntry],
    entry: &RestoreEntry,
    seen: &mut Seen,
    outcome: &mut ContentOutcome,
) -> Result<Option<Look>> {
    let place = place_of(context, &entry.path)?;
    let existing = match context.output.examine(&place, entry.size)? {
        Examined::Missing => return Ok(Some(Look::Missing)),
        Examined::Other => return Ok(Some(Look::Other)),
        Examined::File(existing) => existing,
    };
    let metadata = context.existing_metadata(entry, existing.file()).await?;
    let (same, mut problems) =
        existing.compare_metadata(&entry.attributes, context.owner, &metadata);
    if same
        && problems.only_plain_differs()
        && let Ok(true) = existing.probe_plain(&context.output, &place, &metadata)
    {
        problems = problems.plain_refused();
    }
    if !same || problems.differs() {
        context.notices.note(&entry.path, problems.left_alone());
        return Ok(Some(Look::Other));
    }
    let separate =
        metadata.late_file_acl() || super::metadata::file_denies_delete(existing.file().as_fd());
    if separate && entry.link_group.is_some() {
        problems.kept_apart();
    }
    if entry.link_group.is_some() && !metadata.link_capability_matches(existing.file()) {
        problems.note_capability_apart();
    }
    if let Some(set) = seen.files.get(&existing.inode()) {
        // One file under two names: as on record only for two names of a
        // set. Files of their own on record are not one file.
        return Ok(Some(
            if !separate && set.is_some() && *set == link_key(context, entry) {
                context
                    .notices
                    .note_unapplied(&entry.path, metadata.unapplied(problems));
                Look::File {
                    existing: Arc::from(existing),
                    linked: true,
                    problems,
                }
            } else {
                Look::Other
            },
        ));
    }
    // What this restore would not have made is not read.
    let (inode, links) = (existing.inode(), existing.links());
    let whole = |seen: &mut Seen| {
        if separate {
            links == 1
        } else {
            seen.has_its_names(context, names, entry, inode, links)
        }
    };
    if !whole(seen) {
        return Ok(Some(Look::Other));
    }
    let (id, key, size) = (entry.hash, context.naming_key.clone(), entry.size);
    let (existing, same) = tokio::task::spawn_blocking(move || {
        let same = check_content(existing.file(), size, &id, &key);
        (existing, same)
    })
    .await?;
    #[cfg(test)]
    AFTER_READ.try_with(|hook| hook()).unwrap_or(Ok(()))?;
    if !same.context("cannot read what has its name to compare it with the backup")? {
        seen.is_another(context, entry, inode);
        return Ok(Some(Look::Other));
    }
    // Changed while it was read, it is not known to be what was read. A name
    // can move without a new change time, so they are looked up as well.
    if (links > 1 && !whole(seen)) || !context.output.keep(&existing)? {
        seen.count_anew(context, entry);
        return Ok(None);
    }
    seen.files.insert(inode, link_key(context, entry));
    outcome.checked += size;
    context
        .notices
        .note_unapplied(&entry.path, metadata.unapplied(problems));
    Ok(Some(Look::File {
        existing: Arc::from(existing),
        linked: false,
        problems,
    }))
}

/// A content whose name `seed` was found to be the file on record.
struct Found<'a> {
    names: &'a [RestoreEntry],
    seed: usize,
    existing: Arc<Existing>,
    problems: Problems,
    /// The names before it that were missing: the others before it are
    /// told already.
    missing: &'a [usize],
}

impl Found<'_> {
    /// Tell each name, from what the first look `told` of those before the
    /// seed: the set of names of the seed first, then each set (or name of
    /// no set) in turn.
    async fn complete(
        &self,
        context: &Context<'_>,
        mut seen: Seen,
        mut told: ContentOutcome,
    ) -> ContentOutcome {
        let group = self.names.get(self.seed).and_then(|seed| seed.link_group);
        let of_the_seed =
            |entry: &RestoreEntry| entry.link_group.is_some() && entry.link_group == group;
        let mut first: Vec<usize> = vec![self.seed];
        first.extend(
            self.names
                .iter()
                .enumerate()
                .filter(|&(index, entry)| index != self.seed && of_the_seed(entry))
                .map(|(index, _)| index),
        );
        self.one_set(context, &first, &mut seen, &mut told).await;

        let mut set = Vec::new();
        for (index, entry) in self.names.iter().enumerate() {
            if index == self.seed || of_the_seed(entry) {
                continue;
            }
            let joins = entry.link_group.is_some()
                && set
                    .last()
                    .and_then(|last: &usize| self.names.get(*last))
                    .is_some_and(|last| last.link_group == entry.link_group);
            if !joins && !set.is_empty() {
                self.one_set(context, &set, &mut seen, &mut told).await;
                set.clear();
            }
            set.push(index);
        }
        if !set.is_empty() {
            self.one_set(context, &set, &mut seen, &mut told).await;
        }
        told
    }

    /// Tell the names `indices` of one set (or one name of no set): those
    /// that are the file first, so that a name that is missing becomes
    /// another name of one of them.
    async fn one_set(
        &self,
        context: &Context<'_>,
        indices: &[usize],
        seen: &mut Seen,
        outcome: &mut ContentOutcome,
    ) {
        let mut placed = Vec::new();
        let mut missing = Vec::new();
        let mut settled = true;
        let unplaced = outcome.unplaced();
        for &index in indices {
            let Some(entry) = self.names.get(index) else {
                continue;
            };
            // Told by the first look.
            if index < self.seed && self.missing.binary_search(&index).is_err() {
                settled = false;
                continue;
            }
            let looked = if index == self.seed {
                Ok(Look::File {
                    existing: self.existing.clone(),
                    linked: false,
                    problems: self.problems,
                })
            } else {
                look(context, self.names, entry, seen, outcome).await
            };
            match looked {
                Ok(Look::File {
                    existing,
                    linked,
                    problems,
                }) => {
                    keep(
                        context,
                        entry,
                        &existing,
                        linked,
                        problems,
                        &mut placed,
                        outcome,
                    );
                }
                Ok(Look::Missing) => missing.push(entry),
                Ok(Look::Other) => outcome.existing.push(entry.path.clone()),
                Err(err) => outcome
                    .failed
                    .push((entry.path.clone(), format!("{err:#}"))),
            }
        }
        for entry in missing {
            self.give(context, entry, &mut placed, outcome).await;
        }
        super::finish_placed(context, placed, settled && outcome.unplaced() == unplaced).await;
    }

    /// Give `entry`, which is missing, the content: as another name of a
    /// file of its set that is `placed`, or as a copy of the file found,
    /// checked again.
    async fn give(
        &self,
        context: &Context<'_>,
        entry: &RestoreEntry,
        placed: &mut Vec<Placed>,
        outcome: &mut ContentOutcome,
    ) {
        if linked_to_one_of(context, entry, placed, outcome).await {
            return;
        }
        let staged = match stage(context, &entry.path).await {
            Ok(Stage::At(staged)) => staged,
            Ok(Stage::Exists) => {
                outcome.existing.push(entry.path.clone());
                return;
            }
            Err(err) => {
                outcome
                    .failed
                    .push((entry.path.clone(), format!("{err:#}")));
                return;
            }
        };
        let (from, to) = (self.existing.clone(), staged.file());
        let (len, id, key) = (entry.size, entry.hash, context.naming_key.clone());
        let copied = tokio::task::spawn_blocking(move || {
            copy_content(from.file(), &to, len, &id, &key, |scan| scan(0..len))
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|copied| copied);
        if let Err(err) = copied {
            let reason = discarded(staged, format!("{err:#}")).await;
            outcome.failed.push((entry.path.clone(), reason));
            return;
        }
        if let Some(progress) = context.progress {
            progress.advance(0, len);
        }
        publish(context, staged, len, entry, placed, outcome).await;
    }
}

/// Count `existing`, found to be the file of `entry`, as in place, as it is.
/// The first of its set on its volume is the file the names of the set that
/// are missing are given (`placed`); another that is a file of its own is in
/// place as content, and told apart.
fn keep(
    context: &Context<'_>,
    entry: &RestoreEntry,
    existing: &Arc<Existing>,
    linked: bool,
    problems: Problems,
    placed: &mut Vec<Placed>,
    outcome: &mut ContentOutcome,
) {
    let given = existing.given(&entry.attributes);
    // Matching the record proves that this inode can supply the content.
    // Only publication in this run proves that we may change its flags.
    context
        .output
        .flags
        .kept(&entry.path, entry.attributes.flags, existing.file().as_fd());
    outcome.placed(context.progress, entry.size);
    outcome.already += 1;
    outcome.linked += usize::from(linked);
    outcome.apart += usize::from(problems.capability_apart() && existing.links() == 1);
    outcome.tally(&entry.path, given, &entry.attributes);
    context.notices.note(&entry.path, problems);
    if entry.link_group.is_none() || problems.set_unavailable() || problems.split() {
        return;
    }
    let device = existing.inode().0;
    if placed
        .iter()
        .any(|placed| placed.origin.device() == device && placed.matches(context, entry))
    {
        if !linked {
            outcome.apart += 1;
        }
    } else if let Ok(origin) = existing.origin() {
        placed.push(Placed {
            origin: Arc::new(origin),
            path: entry.path.clone(),
            extended: entry.extended,
            attributes: entry.attributes,
            metadata: link_metadata(entry, context.output.flags.system),
            given,
            problems,
            new_links: None,
        });
    }
}
