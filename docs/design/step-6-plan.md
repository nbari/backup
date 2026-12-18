# Step 6: ordered catalog migrations

From the first release meant for real backups, a catalog format change must
carry a catalog forward instead of refusing it.
[Issue #25](https://github.com/nbari/backup/issues/25) · [Step 5](step-5-plan.md)

## Format numbers

- `CATALOG_FORMAT` is the format this binary writes. `OLDEST_FORMAT` is the
  oldest one it brings forward. `MIGRATIONS` is a constant array of
  `CATALOG_FORMAT - OLDEST_FORMAT` entries (the length is checked at compile
  time); entry `i` turns format `OLDEST_FORMAT + i` into the next one.
- Today both are 45 and the list is empty. Until the first release meant for
  real backups a schema change still bumps both numbers and breaks earlier
  catalogs. The owner freezes `OLDEST_FORMAT` with that release; from then on
  a schema change bumps `CATALOG_FORMAT` and appends a migration. A shipped
  migration is never edited.
- `check_catalog_format` gives one of: current; older and supported
  (`OLDEST_FORMAT <= n < CATALOG_FORMAT`); older than supported; newer; a
  0.1.x catalog; not a catalog. Only a current catalog is opened. The messages
  say which binary is needed: a newer one for a newer catalog, an intermediate
  release for a catalog older than supported.
- `tests/fixtures/catalog/schema-{N}.sql` holds the normalized schema of each
  format from `OLDEST_FORMAT` on, and the binary embeds them (`include_str!`).
  Normalized means: every `sqlite_schema` row with SQL (tables, indexes,
  triggers and views; names starting with `sqlite_` left out), keyed by type
  and name and compared as a set, with identifier quotes and whitespace folded
  and comments removed.
- `Config (name, value)` keeps its shape from `OLDEST_FORMAT` on, and so does
  its `public_key` row with its encoding: reading the public key of a catalog
  depends on nothing else, in that format and every later one.
- Each migration names the release it first shipped in, so a message can say
  which releases read a format.

## Readers and a migration exclude each other

A reader looks at the catalog in many snapshots (every query of a read-only
pool is one), and SQLite prepares its statements again after a schema change
without an error. A reader that saw format N would go on reading format N+1
with the meaning of N. So:

- Every command that reads the catalog of a backup without the writer lock
  holds a shared `flock` on `{name}.read` in the configuration directory, named
  from the backup's name as the writer lock is, for as long as any connection
  to that catalog is open: the lock lives with the reading pool (and beside a
  connection that `attach_work` gave the catalog), not with the value that
  made it. It is taken after a look that the file carries the catalog mark and
  before the format is read. A private image (the staging catalog of
  `recover`, the image of a restore replan) takes none.
- `{name}.read` is opened read-only by readers and by a migration alike
  (`flock` needs no write access). Whoever finds it missing beside an existing
  catalog creates it (`O_CREAT | O_EXCL`, then an ordinary open) with the
  catalog file's permission bits and, when root makes it, the catalog file's
  owner and group, as SQLite does for its own side files: a restore run as
  root must not leave a file its owner cannot open. It is never deleted, and
  `new` takes an existing one as it takes an existing writer lock file.
- A reader that shares the catalog with writers (`Reading::Shared`) and cannot
  hold the lock is refused. Only a reader of a catalog in a directory it
  cannot write, which already reads the file as nobody's to change
  (`Reading::Unchanging`), goes on without the lock when it cannot open it.
- A migration takes the exclusive lock without blocking, after the writer
  lock, only once it has read an older format under the writer lock, and
  releases it before it returns. No reader of that catalog may be open in the
  migrating process: its own shared lock would hold it back for good. While
  another reader runs the migration is `CatalogBusy` (status 75), or it waits
  with `--wait`; readers that overlap can keep it waiting. A migration that
  cannot open or lock the file does not run.
- This ships with the freeze: a binary released then cannot be taught it
  later. A restore that replans keeps its check that the format is the one it
  started with, as a second guard.

## Who brings a catalog forward

- Only a command that holds the writer lock and writes: `run`,
  `verify --repair`, `prune` and an `edit` that changes something. It happens
  once, right after the lock is taken (the callers of `lock_backup` in the
  CLI except `run --dry-run`, and `edit` after it takes its own), before
  anything reads the catalog.
  The entry point takes the lock as a witness
  (`migrate::bring_forward(db_path, &CatalogLock)`). `SqliteCatalog::open`
  never migrates: given an older supported catalog it returns the typed error
  `NeedsMigration`.
- A command that only reads (`view`, `show`, `restore`, `verify`,
  `prune --dry-run`, an `edit` without changes) and `run --dry-run` never
  write. An older supported catalog is refused with a message that names the
  format and says that `backup run NAME` (or any command that writes) brings
  it forward. `show` lists such a backup as one to bring forward and goes on
  with the others. There is no `migrate` command.
- `recover` looks at the other catalogs of the configuration directory only
  for their public key. It reads it in one read-only statement, without the
  reader lock, from any catalog of `OLDEST_FORMAT` or later, newer ones
  included: a catalog of another backup that was not brought forward, is being
  brought forward, or was written by a newer release does not stop a recovery.
- The catalog image `recover` fetches is a private file whose original stays
  at the destination. After its length, hash and head commitment are checked
  as today, an older supported image is brought forward in place, with no copy
  and no reader lock (`migrate::bring_forward_private`), before it is opened;
  `adopt_recovered` records the commitment of the image as it was fetched. A
  restore that replans does not bring an image forward: an image in another
  format is not used for the replan, and the restore goes on with what it has.
- The files of `.{name}.publish` describe images as they were published, and a
  pending publication resumes from the bytes kept before the migration. The
  publisher reuses pieces by page hash, so after a migration it only reuses
  less. A migration marks no publication owed.

## The copy kept before migrating

- Before the first step, under both locks, the catalog as it is goes to
  `{name}.db.format-{N}` beside it (N the format it has): SQLite's online
  backup from a read-only connection (it carries what is committed in the
  write-ahead log) into a new file of mode 0600 with a temporary name of the
  same family, switched to `journal_mode = DELETE` so it has no side files,
  synced, checked through an immutable read (the catalog mark, format N, the
  page count of the source), renamed into place, and the directory synced. An
  existing copy of that name is replaced by the rename. A copy that cannot be
  made stops the command with the catalog untouched.
- One copy per format an attempt starts from. Nothing deletes a copy. The
  command says on standard error, also with `-q`, from which format to which
  it brought the catalog and where the copy is.
- The whole family `{name}.db.format-*` (temporary names included) is reserved
  like the other work names of a backup (`reserved_work_name`,
  `is_kept_by_a_backup`): a run does not store it, `new` refuses a name that
  has one, and `recover` does not take it for a catalog (it does not end in
  `.db`). `{name}.read` is reserved the same way.
- Going back has one procedure, in README: with no command of the backup
  running, remove `{name}.db-wal`, `{name}.db-shm` and `{name}.db-journal`,
  put the copy in the catalog's place, and run the release that wrote that
  format. The side files must go first: SQLite would replay the migrated
  write-ahead log into the copy. The migrated catalog is moved aside, not
  written over. The notice of a migration names the releases that read the
  copy. Going back is clean only while nothing was published from the migrated
  catalog; afterwards the destination holds a head the copy does not know, the
  older binary refuses the destination, and the way on is the newer binary
  (with `recover` if the migrated catalog is gone).

## Running the steps

- Before the copy and before any step, with nothing written: the catalog's
  normalized schema must equal `schema-{from}.sql`, and `PRAGMA
  foreign_key_check` must give no row. A catalog that is not what its format
  says is refused as it is, with the object or the row named.
- One connection of its own, not the pool, with `foreign_keys = OFF` set
  before the transaction (a table rebuild needs it). Each step runs in one
  `IMMEDIATE` transaction: the step; `PRAGMA foreign_key_check` (any row fails
  the step); the normalized schema compared with `schema-{from + 1}.sql`;
  every `sqlite_sequence` value compared with the one before the step (none
  may go down while its table exists); `user_version = from + 1`; the commit,
  synced as every catalog commit is (`synchronous = FULL`, `fullfsync`). A
  step that fails rolls back and leaves the catalog at the format it had; the
  steps before it stay committed, and the next attempt resumes there.
- A step changes a table by SQLite's documented procedure: drop every view and
  trigger; create the new table from the `CREATE` text of the new format, copy
  the rows, drop the old table, rename the new one; carry the table's
  `sqlite_sequence` value over (`Entries` and `LinkGroups` number rows once and
  never again); then create the indexes of the rebuilt tables and every
  trigger and view of the new format from its text. `ALTER TABLE ... ADD
  COLUMN` is not used, so a migrated schema is the fresh one, CHECK
  constraints included. The runner gives a step helpers for exactly this, and
  takes its oldest and current format, its steps and its schema texts as
  arguments, so tests run it (and the classifier, and `recover`) over formats
  of their own.
- A step is a function over the transaction. It may page through a table by
  primary key; nothing in memory grows with the catalog. It may empty a
  derived table (`StatCache`) instead of converting it; the next run then
  reads the files again. Between steps the write-ahead log is checkpointed
  (`PASSIVE`; a checkpoint that could not finish is not an error).
- The pool opens only after the last step. A failure exits with status 1 and
  names the step and what ran out or did not hold. A migration needs room for
  the copy, for the write-ahead log of its largest step and for SQLite's
  temporary files.

## Fixtures and tests

- `tests/fixtures/catalog/format-{OLDEST}.db` is a checked-in catalog in the
  oldest supported format, in `journal_mode = DELETE`, written by an ignored
  test through the real commands and the test hooks: two disk destinations;
  versions with unchanged, modified, deleted and reverted files, deduplicated
  content, a directory, a symlink, hard links, a name that is not UTF-8, an
  unread root; a pruned version; a retiring and a deleted pack copy; a pending
  delete intent; publication heads; and the highest `entry_id` and
  `link_group` deleted, so `sqlite_sequence` is above every row. Beside it,
  `format-{OLDEST}.expected` lists what the catalog says: every version, and
  per completed version its restore entries (path bytes in hex, kind, mode,
  mtime, size, content id, link group), the chunk manifest of each content,
  the pack locations of each chunk, and `sqlite_sequence`. Tests copy the
  fixture to a temporary directory before they open it.
- A test fails when the fresh schema of this build differs from
  `schema-{CATALOG_FORMAT}.sql`: a schema change without a new format number
  does not pass. The ignored test writes the fixture, its listing and the
  schema file of a new number, removes those of a number below
  `OLDEST_FORMAT`, and refuses to replace a schema file that exists with other
  content.
- The fixture opens, is brought forward to the current format, and reads back
  the expected listing through the catalog's own queries. Each migration has a
  test: the fixture brought to its source format, the step applied, the schema
  equal to `schema-{N+1}.sql`, and the rows it moved checked.
- The runner is tested with steps of its own, since the shipped list is empty:
  the steps run in order and each sets the format in its transaction; a
  rebuild of a table that a view and another table's trigger name, with its
  sequence carried; a step that fails at any point (its body, the foreign-key
  check, the schema comparison, a sequence that went down) leaves every row
  and the schema as they were and the format at the step's source; a run
  stopped between two steps resumes at the second; a catalog whose schema is
  not its format's, or with a foreign-key violation, is refused with the file
  unchanged and no copy made; a newer catalog, one older than supported, a
  0.1.x catalog and a foreign database are refused with the file unchanged
  (bytes compared); the copy is the catalog as it was, by page, with no side
  file; a copy that cannot be written stops the migration before the first
  step; going back by the documented procedure from a migrated catalog killed
  with its write-ahead log in place opens at the copy's format with its rows;
  a reader refuses an older supported catalog and changes nothing; a migration
  is busy while a reader holds its lock and runs once it is gone; a reader
  that starts during a migration waits for its end or is refused, and never
  reads two formats; the reader lock file made by one user (root included,
  where the test can be root) is locked shared and exclusive by the catalog's
  owner; a private image gets no lock file and its scratch directory closes
  clean; `show` lists an older catalog and the others; `run --dry-run` and an
  `edit` without changes refuse an older catalog and write nothing;
  `recover` brings an older image forward in its private
  file, leaves the object at the destination as it was and reads the public
  key of another backup's older catalog; a restore replan leaves an image in
  another format unused; a run does not store the copy.
- `AGENTS.md` says how to add a migration and when `OLDEST_FORMAT` freezes.

## Out of scope

Stored objects carry their own versions (the key wrap, the sealed catalog
framing, the pack format). The key cache is private state a command rebuilds.
Going back to an older format is the copy, never a reverse migration.
Migrating by building a fresh catalog and renaming it over the old one was
considered and left: it departs from one transaction per step, and a rename
under open connections is what SQLite warns against.

## For the owner to decide

- When `OLDEST_FORMAT` freezes (the first release meant for real backups).
- Steps commit one by one, as the issue says, so a migration of several steps
  that fails in the middle leaves the catalog at an intermediate format, which
  this binary resumes from but no release may read. One transaction for the
  whole chain would leave it untouched instead, at the price of a write-ahead
  log as large as all steps together.
- A migration never waits for readers unless `--wait` is given; a long restore
  holds it back with status 75.

## Commits

1. The format classes and messages, `OLDEST_FORMAT`, the empty list,
   `schema-45.sql` embedded with its test and the ignored test that writes a
   schema file, the reader lock, the runner with its copy, checks, helpers and
   tests of its own steps, the writers' entry point, the readers' refusal,
   `show`, the reserved names.
2. `recover`: the fetched image brought forward, the public key of another
   backup's older catalog; the restore replan's refusal of an image in another
   format.
3. The fixture, its expected listing and their tests, with the ignored test
   that writes them; `AGENTS.md`, `README.md` and `DESIGN.md`.
