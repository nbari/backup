CREATE TABLE ArchivedPublicationHeads (
        ident BLOB NOT NULL CHECK (length(ident) = 16),
        layout TEXT NOT NULL CHECK (layout IN ('filesystem', 's3')),
        gen INTEGER NOT NULL REFERENCES Publications(gen),
        head_digest BLOB NOT NULL CHECK (length(head_digest) = 32),
        PRIMARY KEY (ident, layout, gen)
    ) STRICT, WITHOUT ROWID;

CREATE TABLE AttributeContents (
        set_id INTEGER NOT NULL REFERENCES AttributeSets(set_id) ON DELETE CASCADE,
        item INTEGER NOT NULL CHECK (item BETWEEN 0 AND 4294967295),
        content_id INTEGER NOT NULL REFERENCES Contents(content_id),
        PRIMARY KEY (set_id, item)
    ) STRICT, WITHOUT ROWID;

CREATE TABLE AttributeSets (
        set_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (set_id > 0),
        hash BLOB NOT NULL CHECK (length(hash) = 32),
        data BLOB NOT NULL
    ) STRICT;

CREATE TABLE CatalogObjects (
        dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
        kind TEXT NOT NULL CHECK (kind IN ('manifest', 'piece')),
        hash BLOB NOT NULL CHECK (length(hash) = 32),
        len INTEGER NOT NULL CHECK (len > 0),
        first_gen INTEGER NOT NULL CHECK (first_gen > 0),
        last_gen INTEGER NOT NULL CHECK (last_gen BETWEEN first_gen AND 4611686018427387904),
        CHECK (kind != 'manifest' OR first_gen = last_gen),
        PRIMARY KEY (dest_id, kind, hash, first_gen)
    ) STRICT, WITHOUT ROWID;

CREATE TABLE Chunks (
    chunk_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (chunk_id > 0),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    size INTEGER NOT NULL CHECK (size BETWEEN 1 AND 4194304)
) STRICT;

CREATE TABLE Config (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) STRICT;

CREATE TABLE ContentChunks (
    content_id INTEGER NOT NULL REFERENCES Contents(content_id),
    seq       INTEGER NOT NULL CHECK (seq >= 0),
    chunk_id  INTEGER NOT NULL REFERENCES Chunks(chunk_id),
    offset    INTEGER NOT NULL CHECK (offset >= 0),
    PRIMARY KEY (content_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE Contents (
            content_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (content_id > 0),
            form INTEGER NOT NULL CHECK (form IN (0, 1, 2)),
            hash BLOB CHECK (length(hash) = 32),
            chunk_id INTEGER REFERENCES Chunks(chunk_id),
            size INTEGER NOT NULL CHECK (size >= 0),
            chunks INTEGER NOT NULL CHECK (chunks >= 0),
            profile INTEGER NOT NULL CHECK (profile = 1),
            CHECK (
                (form = 0 AND hash IS NULL AND chunk_id IS NULL AND size = 0 AND chunks = 0)
                OR (form = 1 AND hash IS NULL AND chunk_id IS NOT NULL AND size > 0 AND chunks = 1)
                OR (form = 2 AND hash IS NOT NULL AND chunk_id IS NULL AND size > 0 AND chunks >= 2)
            )
        ) STRICT;

CREATE TABLE DeleteAttemptCounter (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    next_attempt INTEGER NOT NULL CHECK (next_attempt > 0)
) STRICT;

CREATE TABLE DeleteIntents (
    intent_id INTEGER PRIMARY KEY,
    ident BLOB NOT NULL CHECK (length(ident) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('pack', 'head', 'manifest', 'piece')),
    name TEXT NOT NULL,
    receipt BLOB NOT NULL UNIQUE CHECK (length(receipt) = 16),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    object_len INTEGER NOT NULL CHECK (object_len >= 0),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    barrier_gen INTEGER NOT NULL CHECK (barrier_gen >= 0),
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'settled', 'cancelled')),
    confirmed INTEGER NOT NULL DEFAULT 0 CHECK (confirmed IN (0, 1)),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    reason TEXT,
    delete_mode TEXT NOT NULL CHECK (delete_mode IN ('disk', 's3-key-only', 's3-version')),
    version_id TEXT CHECK (version_id != '' AND version_id != 'null'
        AND version_id NOT GLOB '*[^!-~]*' AND instr(version_id, char(0)) = 0),
    dispatch_started INTEGER NOT NULL DEFAULT 0 CHECK (dispatch_started IN (0, 1)),
    wait_kind TEXT CHECK (wait_kind IN ('timed', 'hold', 'proof', 'mode-changed', 'uncertain')),
    retry_at INTEGER,
    CHECK ((delete_mode = 's3-version') = (version_id IS NOT NULL)),
    CHECK ((wait_kind IS 'timed') = (retry_at IS NOT NULL)),
    CHECK (state != 'cancelled' OR active = 0),
    UNIQUE (ident, kind, name, attempt),
    CHECK ((kind = 'head') = (generation > 0)),
    CHECK (kind != 'head' OR object_len = 0)
) STRICT;

CREATE TABLE DestinationAttempts (
        dest_id INTEGER PRIMARY KEY REFERENCES Destinations(dest_id) ON DELETE CASCADE,
        acked_gen INTEGER NOT NULL DEFAULT 0 CHECK (acked_gen BETWEEN 0 AND 4611686018427387904),
        acked_state_digest BLOB CHECK (length(acked_state_digest) = 32),
        publication_fresh INTEGER NOT NULL DEFAULT 0 CHECK (publication_fresh IN (0, 1)),
        pack_hold_dirty INTEGER NOT NULL DEFAULT 1 CHECK (pack_hold_dirty IN (0, 1)),
        prune_barrier_gen INTEGER NOT NULL DEFAULT 0
            CHECK (prune_barrier_gen BETWEEN 0 AND 4611686018427387904),
        CHECK ((acked_gen = 0) = (acked_state_digest IS NULL))
    ) STRICT;

CREATE TABLE Destinations (
        dest_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (dest_id > 0),
        kind TEXT NOT NULL CHECK (kind IN ('filesystem', 's3', 'detached')),
        target TEXT NOT NULL UNIQUE,
        ident BLOB UNIQUE CHECK (length(ident) = 16),
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),
        floor_gen INTEGER NOT NULL DEFAULT 0
            CHECK (floor_gen BETWEEN 0 AND 4611686018427387904),
        floor_head BLOB CHECK (length(floor_head) = 32),
        s3_retention_mode TEXT CHECK (s3_retention_mode IN ('COMPLIANCE', 'GOVERNANCE')),
        s3_retention_days INTEGER CHECK (s3_retention_days BETWEEN 1 AND 365),
        host_can_delete INTEGER NOT NULL DEFAULT 0 CHECK (host_can_delete IN (0, 1)),
        term_seen INTEGER NOT NULL DEFAULT 0 CHECK (term_seen >= 0),
        size_limit INTEGER CHECK (size_limit > 0),
        CHECK ((s3_retention_mode IS NULL) = (s3_retention_days IS NULL)),
        CHECK (s3_retention_mode IS NULL OR kind IN ('s3', 'detached')),
        CHECK ((floor_gen = 0) = (floor_head IS NULL)),
        CHECK (floor_gen = 0 OR ident IS NOT NULL),
        CHECK (kind = 's3' OR ident IS NOT NULL)
    ) STRICT;

CREATE TABLE Encodings (
    enc_id   INTEGER PRIMARY KEY AUTOINCREMENT CHECK (enc_id > 0),
    chunk_id INTEGER NOT NULL CHECK (chunk_id > 0),
    key_id   INTEGER NOT NULL CHECK (key_id > 0),
    seq      INTEGER NOT NULL CHECK (seq >= 0),
    codec    INTEGER NOT NULL CHECK (codec IN (0, 1)),
    enc_len  INTEGER NOT NULL CHECK (enc_len > 0),
    enc_hash BLOB NOT NULL CHECK (length(enc_hash) = 32),
    UNIQUE (key_id, seq)
) STRICT;

CREATE TABLE Ends (
            entry_id INTEGER PRIMARY KEY REFERENCES Entries(entry_id) ON DELETE CASCADE,
            last_version INTEGER NOT NULL CHECK (last_version > 0)
        ) STRICT;

CREATE TABLE Entries (
            entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
            path_id INTEGER NOT NULL,
            name BLOB NOT NULL,
            kind TEXT NOT NULL
                CHECK (kind IN ('file', 'dir', 'symlink', 'fifo', 'socket', 'char', 'block')),
            content_id INTEGER,
            size INTEGER,
            target BLOB,
            rdev_major INTEGER,
            rdev_minor INTEGER,
            first_version INTEGER NOT NULL CHECK (first_version > 0),
            mode INTEGER NOT NULL CHECK (mode BETWEEN 0 AND 4095),
            uid INTEGER NOT NULL CHECK (uid BETWEEN 0 AND 4294967295),
            gid INTEGER NOT NULL CHECK (gid BETWEEN 0 AND 4294967295),
            user_name_id INTEGER REFERENCES Names(name_id),
            group_name_id INTEGER REFERENCES Names(name_id),
            mtime_sec INTEGER NOT NULL,
            mtime_nsec INTEGER NOT NULL CHECK (mtime_nsec BETWEEN 0 AND 999999999),
            btime_sec INTEGER,
            btime_nsec INTEGER CHECK (btime_nsec BETWEEN 0 AND 999999999),
            flags INTEGER,
            state INTEGER NOT NULL DEFAULT 0 CHECK (state BETWEEN 0 AND 3),
            link_group INTEGER,
            attrs_id INTEGER REFERENCES AttributeSets(set_id),
            attrs_state INTEGER NOT NULL DEFAULT 4 CHECK (attrs_state BETWEEN 0 AND 4),
            acl_state INTEGER NOT NULL DEFAULT 4 CHECK (acl_state BETWEEN 0 AND 4),
            flags_state INTEGER NOT NULL DEFAULT 4 CHECK (flags_state BETWEEN 0 AND 4),
            is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)), attrs_capture INTEGER NOT NULL DEFAULT 0 CHECK (attrs_capture BETWEEN 0 AND 2), access_acl INTEGER NOT NULL DEFAULT 0 CHECK (access_acl BETWEEN 0 AND 3), default_acl INTEGER NOT NULL DEFAULT 0 CHECK (default_acl BETWEEN 0 AND 3), attrs_missing INTEGER NOT NULL DEFAULT 0 CHECK (attrs_missing BETWEEN 0 AND 63), attrs_system INTEGER CHECK (attrs_system BETWEEN 1 AND 3),

            FOREIGN KEY (path_id) REFERENCES Paths(path_id),
            FOREIGN KEY (content_id) REFERENCES Contents(content_id),
            FOREIGN KEY (link_group) REFERENCES LinkGroups(link_group),
            CHECK ((kind = 'file') = (content_id IS NOT NULL)),
            CHECK ((kind = 'file') = (size IS NOT NULL) AND coalesce(size, 0) >= 0),
            CHECK ((kind = 'symlink') = (target IS NOT NULL)),
            CHECK (target IS NULL OR (length(target) > 0 AND instr(target, x'00') = 0)),
            CHECK ((kind IN ('char', 'block')) = (rdev_major IS NOT NULL)),
            CHECK ((rdev_major IS NULL) = (rdev_minor IS NULL)),
            CHECK (rdev_major BETWEEN 0 AND 4294967295 AND rdev_minor BETWEEN 0 AND 4294967295),
            CHECK ((btime_sec IS NULL) = (btime_nsec IS NULL)),
            CHECK ((flags IS NOT NULL) = (flags_state = 1)),
            CHECK (attrs_id IS NULL OR attrs_state = 1 OR acl_state = 1),
            CHECK (state NOT IN (1, 3) OR kind = 'file'),
            CHECK (link_group IS NULL OR kind = 'file'),
            CHECK (name <> x'' OR kind = 'dir'),

            UNIQUE(path_id, name, first_version)
        ) STRICT;

CREATE TABLE Excludes (
            pattern BLOB PRIMARY KEY CHECK (length(pattern) > 0),
            added_at INTEGER NOT NULL DEFAULT (unixepoch())
        ) STRICT, WITHOUT ROWID;

CREATE TABLE Generations (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        catalog_gen INTEGER NOT NULL DEFAULT 0
            CHECK (catalog_gen BETWEEN 0 AND 4611686018427387904),
        copies_changed_gen INTEGER NOT NULL DEFAULT 0
            CHECK (copies_changed_gen BETWEEN 0 AND 4611686018427387905),
        losses INTEGER NOT NULL DEFAULT 0 CHECK (losses >= 0)
    ) STRICT;

CREATE TABLE HeldVersions (
        version_id INTEGER NOT NULL,
        dest_id INTEGER NOT NULL,
        held_at INTEGER NOT NULL DEFAULT (unixepoch()),
        seal_gen INTEGER NOT NULL CHECK (seal_gen BETWEEN 1 AND 4611686018427387905),

        PRIMARY KEY (version_id, dest_id),
        FOREIGN KEY (version_id) REFERENCES Versions(version_id),
        FOREIGN KEY (dest_id) REFERENCES Destinations(dest_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;

CREATE TABLE ImageExpiry (
        table_name TEXT NOT NULL,
        first_id INTEGER NOT NULL,
        second_id INTEGER NOT NULL,
        expired_at INTEGER NOT NULL,
        PRIMARY KEY (table_name, first_id, second_id)
    ) STRICT, WITHOUT ROWID;

CREATE TABLE ImageMark (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        revision INTEGER NOT NULL CHECK (revision > 0),
        rebuilt_revision INTEGER CHECK (rebuilt_revision > 0 AND rebuilt_revision <= revision),
        rebuild_id BLOB CHECK (length(rebuild_id) = 16),
        backup_id BLOB NOT NULL CHECK (length(backup_id) = 32),
        floors BLOB NOT NULL,
        names_len INTEGER CHECK (names_len > 0),
        names_digest BLOB CHECK (length(names_digest) = 32),
        content_len INTEGER CHECK (content_len > 0),
        content_digest BLOB CHECK (length(content_digest) = 32),
        checked_at INTEGER,
        checked_hash BLOB CHECK (length(checked_hash) = 32),
        names_private_expired_at INTEGER,
        content_private_expired_at INTEGER,
        CHECK ((checked_hash IS NULL) = (checked_at IS NULL)),
        CHECK (checked_at IS NOT NULL OR (names_private_expired_at IS NULL AND content_private_expired_at IS NULL)),
        CHECK ((rebuilt_revision IS NULL) = (rebuild_id IS NULL)),
        CHECK (checked_at IS NULL OR rebuilt_revision IS NOT NULL),
        CHECK ((checked_at IS NULL) = (names_len IS NULL)),
        CHECK ((names_len IS NULL) = (names_digest IS NULL)),
        CHECK ((names_len IS NULL) = (content_len IS NULL)),
        CHECK ((names_len IS NULL) = (content_digest IS NULL))
    ) STRICT;

CREATE TABLE KeyWraps (
    key_id INTEGER NOT NULL REFERENCES Keys(key_id),
    recipient_id INTEGER NOT NULL REFERENCES Recipients(recipient_id),
    ephemeral_public_key BLOB NOT NULL CHECK (length(ephemeral_public_key) = 32),
    wrapped BLOB NOT NULL CHECK (length(wrapped) = 61),
    PRIMARY KEY (key_id, recipient_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE Keys (                -- one per pack key
    key_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (key_id > 0),
    ident  BLOB NOT NULL CHECK (length(ident) = 16),
    kind   TEXT NOT NULL CHECK (kind IN ('pack', 'catalog')),
    retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    session_id INTEGER REFERENCES Sessions(session_id) CHECK (session_id IS NULL OR kind = 'pack'),
    UNIQUE (session_id, ident)
) STRICT;

CREATE TABLE LinkGroups (
        link_group INTEGER PRIMARY KEY AUTOINCREMENT,
        first_version INTEGER NOT NULL CHECK (first_version > 0)
    ) STRICT;

CREATE TABLE LostChunks (
    chunk_id INTEGER PRIMARY KEY REFERENCES Chunks(chunk_id) ON DELETE CASCADE,
    accepted_at INTEGER NOT NULL
) STRICT;

CREATE TABLE MountPoints (
            version_id INTEGER NOT NULL REFERENCES Versions(version_id),
            path BLOB NOT NULL,
            dev INTEGER NOT NULL,
            ino INTEGER NOT NULL,
            volume_id INTEGER,
            PRIMARY KEY (version_id, path)
        ) STRICT, WITHOUT ROWID;

CREATE TABLE Names (
            name_id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL CHECK (kind IN ('user', 'group')),
            name BLOB NOT NULL,
            UNIQUE (kind, name)
        ) STRICT;

CREATE TABLE PackCopies (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    state   TEXT NOT NULL CHECK (state IN ('uploaded', 'verified', 'retiring', 'deleted')),
    recorded_gen INTEGER NOT NULL CHECK (recorded_gen >= 1),
    retired_gen INTEGER CHECK (retired_gen BETWEEN recorded_gen AND 4611686018427387904),
    uploaded_at INTEGER, verified_at INTEGER,
    CHECK ((state IN ('retiring', 'deleted')) = (retired_gen IS NOT NULL)),
    PRIMARY KEY (pack_id, dest_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE PackEntries (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    offset  INTEGER NOT NULL CHECK (offset >= 0),
    enc_id  INTEGER NOT NULL REFERENCES Encodings(enc_id),
    PRIMARY KEY (pack_id, offset)
) STRICT, WITHOUT ROWID;

CREATE TABLE PackReads (
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id) ON DELETE CASCADE,
    read_at INTEGER NOT NULL,
    PRIMARY KEY (dest_id, pack_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE Packs (
    pack_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (pack_id > 0),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    len  INTEGER NOT NULL CHECK (len > 0 AND len <= 41943040),
    body_len INTEGER NOT NULL CHECK (body_len BETWEEN 16 AND len),
    orphaned INTEGER NOT NULL DEFAULT 0 CHECK (orphaned IN (0, 1))
) STRICT;

CREATE TABLE Paths (
            path_id INTEGER PRIMARY KEY AUTOINCREMENT,
            path BLOB NOT NULL UNIQUE
        ) STRICT;

CREATE TABLE PrunedVersions (
            version_id INTEGER PRIMARY KEY CHECK (version_id > 0),
            created_gen INTEGER NOT NULL
                CHECK (created_gen BETWEEN 1 AND 4611686018427387905)
        ) STRICT;

CREATE TABLE PublicationHeads (
        gen INTEGER NOT NULL,
        dest_id INTEGER NOT NULL,
        head_digest BLOB NOT NULL CHECK (length(head_digest) = 32),
        state TEXT NOT NULL CHECK (state IN ('pending', 'acknowledged', 'cancelled')),
        manifest_len INTEGER NOT NULL CHECK (manifest_len > 0),
        manifest_digest BLOB NOT NULL CHECK (length(manifest_digest) = 32),
        state_digest BLOB CHECK (length(state_digest) = 32),
        retained INTEGER NOT NULL DEFAULT 0 CHECK (retained IN (0, 1)),
        closure_valid INTEGER NOT NULL DEFAULT 1 CHECK (closure_valid IN (0, 1)),
        prune_proof INTEGER NOT NULL DEFAULT 0 CHECK (prune_proof IN (0, 1)),
        base_gen INTEGER CHECK (base_gen > 0 AND base_gen < gen),
        base_state_digest BLOB CHECK (length(base_state_digest) = 32),

        CHECK (state_digest IS NOT NULL OR state = 'acknowledged'),
        CHECK ((base_gen IS NULL) = (base_state_digest IS NULL)),
        CHECK (base_gen IS NULL OR state_digest IS NOT NULL),
        PRIMARY KEY (gen, dest_id),
        FOREIGN KEY (gen) REFERENCES Publications(gen),
        FOREIGN KEY (dest_id) REFERENCES Destinations(dest_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;

CREATE TABLE Publications (
        gen INTEGER PRIMARY KEY CHECK (gen BETWEEN 1 AND 4611686018427387904),
        image_commitment BLOB NOT NULL CHECK (length(image_commitment) = 32),
        latest_version INTEGER NOT NULL CHECK (latest_version >= 1),
        state TEXT NOT NULL CHECK (state IN ('pending', 'published')),
        recovered INTEGER NOT NULL DEFAULT 0 CHECK (recovered IN (0, 1))
    ) STRICT;

CREATE TABLE Recipients (
    recipient_id INTEGER PRIMARY KEY AUTOINCREMENT,
    public_key   BLOB NOT NULL UNIQUE,
    state        TEXT NOT NULL DEFAULT 'active',
    slot         BLOB,
    suite        INTEGER NOT NULL DEFAULT 0,
    role         INTEGER,
    name         TEXT,
    added_at     INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK (
        (suite = 0 AND recipient_id > 0 AND length(public_key) = 32
            AND state IN ('adding','active','removing')
            AND (slot IS NULL OR length(slot) = 186) AND role IS NULL AND name IS NULL)
        OR (suite = 1 AND length(public_key) = 1216 AND role IS NOT NULL AND (
            (recipient_id = 0 AND role = 0 AND state = 'active' AND slot IS NULL)
            OR (recipient_id > 0 AND role IN (1,2) AND (
                (state = 'active' AND slot IS NOT NULL AND length(slot) = 1241)
                OR (state IN ('pending','removing') AND slot IS NULL)
            ))
        ))
    )
) STRICT;

CREATE TABLE Sources (
            source_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (source_id > 0),
            kind TEXT NOT NULL CHECK (kind IN ('dir', 'file')),
            path BLOB NOT NULL,
            explicit INTEGER NOT NULL CHECK (explicit IN (0, 1)),
            profile INTEGER NOT NULL CHECK (profile = 1),
            added_at INTEGER NOT NULL DEFAULT (unixepoch()),
            UNIQUE (kind, path)
        ) STRICT;

CREATE TABLE StatCache (
            entry_id INTEGER PRIMARY KEY REFERENCES Entries(entry_id),
            size INTEGER NOT NULL,
            mtime_ns INTEGER NOT NULL,
            ctime_ns INTEGER NOT NULL,
            ino INTEGER NOT NULL,
            dev INTEGER NOT NULL,
            nlink INTEGER NOT NULL,
            racy INTEGER NOT NULL CHECK (racy IN (0, 1)),
            weak INTEGER NOT NULL CHECK (weak BETWEEN 0 AND 3)
        , attrs_seen INTEGER NOT NULL DEFAULT 0 CHECK (attrs_seen IN (0, 1))) STRICT;

CREATE TABLE UnreadRoots (
            version_id INTEGER NOT NULL REFERENCES Versions(version_id),
            path BLOB NOT NULL,
            subtree INTEGER NOT NULL CHECK (subtree IN (0, 1)),
            reason_code INTEGER NOT NULL CHECK (reason_code >= 0 OR (reason_code = -1 AND subtree = 1)),
            detail TEXT,
            unread_kind INTEGER NOT NULL DEFAULT 0 CHECK (unread_kind BETWEEN 0 AND 2),
            PRIMARY KEY (version_id, path)
        ) STRICT, WITHOUT ROWID;

CREATE TABLE Versions (
            version_id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at INTEGER NOT NULL DEFAULT (unixepoch()),
            scanned_at INTEGER,
            completed_at INTEGER,
            as_of INTEGER,
            label TEXT CHECK (length(CAST(label AS BLOB)) BETWEEN 1 AND 200),
            pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
            system TEXT NOT NULL DEFAULT 'linux' CHECK (system IN ('linux', 'freebsd', 'macos')),
            files_read INTEGER NOT NULL DEFAULT 0 CHECK (files_read >= 0),
            files_carried INTEGER NOT NULL DEFAULT 0 CHECK (files_carried >= 0),
            files_unread INTEGER NOT NULL DEFAULT 0 CHECK (files_unread >= 0),
            files_torn INTEGER NOT NULL DEFAULT 0 CHECK (files_torn >= 0),
            meta_omitted INTEGER NOT NULL DEFAULT 0 CHECK (meta_omitted >= 0),
            created_gen INTEGER NOT NULL
                CHECK (created_gen BETWEEN 1 AND 4611686018427387905),
            needs_gen INTEGER NOT NULL
                CHECK (needs_gen BETWEEN created_gen AND 4611686018427387905),
            CHECK (completed_at IS NULL OR scanned_at IS NOT NULL)
        ) STRICT;

CREATE TABLE WriteIntents (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    state   TEXT NOT NULL CHECK (state IN ('intended', 'conflict')),
    attempt INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (pack_id, dest_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX idx_catalog_objects_by_end ON CatalogObjects (dest_id, (max(0, length(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0')) - 1) * 4 + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '1') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '2') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '4') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '8')), (first_gen >> (max(0, length(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0')) - 1) * 4 + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '1') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '2') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '4') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '8'))), last_gen);
CREATE INDEX idx_catalog_objects_by_start ON CatalogObjects (dest_id, (max(0, length(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0')) - 1) * 4 + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '1') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '2') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '4') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '8')), (first_gen >> (max(0, length(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0')) - 1) * 4 + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '1') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '2') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '4') + (substr(ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0'), 1, 1) >= '8'))), first_gen);
CREATE INDEX idx_attributecontents_content ON AttributeContents(content_id);

CREATE UNIQUE INDEX idx_attrs_hash ON AttributeSets(hash);

CREATE UNIQUE INDEX idx_chunks_hash ON Chunks(hash);

CREATE INDEX idx_contentchunks_chunk ON ContentChunks(chunk_id);

CREATE INDEX idx_contentchunks_distinct ON ContentChunks(content_id, chunk_id);

CREATE INDEX idx_contents_chunk ON Contents(chunk_id) WHERE chunk_id IS NOT NULL;

CREATE UNIQUE INDEX idx_contents_empty ON Contents(profile) WHERE form = 0;

CREATE UNIQUE INDEX idx_contents_many ON Contents(hash, profile) WHERE form = 2;

CREATE UNIQUE INDEX idx_contents_one ON Contents(chunk_id, profile) WHERE form = 1;

CREATE INDEX idx_delete_intents_active ON DeleteIntents(active, state, kind, ident);

CREATE INDEX idx_delete_intents_archive ON DeleteIntents(ident, active, intent_id);

CREATE INDEX idx_delete_intents_name ON DeleteIntents(ident, active, state, kind, name, intent_id);

CREATE UNIQUE INDEX idx_delete_intents_one ON DeleteIntents(ident, kind, name)
    WHERE active = 1 AND state = 'pending';

CREATE INDEX idx_delete_intents_page ON DeleteIntents(ident, active, state, intent_id);

CREATE INDEX idx_encodings_chunk ON Encodings(chunk_id);

CREATE INDEX idx_ends_version ON Ends(last_version);

CREATE INDEX idx_entries_active_content
        ON Entries(content_id) WHERE is_active = 1 AND content_id IS NOT NULL;

CREATE INDEX idx_entries_active_attr_set ON Entries(attrs_id)
        WHERE is_active = 1 AND attrs_id IS NOT NULL;

CREATE INDEX idx_entries_active_attrs ON Entries(entry_id)
        WHERE is_active = 1 AND attrs_id IS NOT NULL;

CREATE INDEX idx_entries_attrs ON Entries(attrs_id) WHERE attrs_id IS NOT NULL;

CREATE INDEX idx_entries_attrs_missing ON Entries(entry_id)
        WHERE is_active = 1 AND attrs_missing != 0;

CREATE INDEX idx_entries_content
        ON Entries(content_id);

CREATE INDEX idx_entries_link_group
        ON Entries(link_group)
        WHERE link_group IS NOT NULL AND is_active = 1;

CREATE INDEX idx_entries_link_group_history
        ON Entries(link_group) WHERE link_group IS NOT NULL;

CREATE UNIQUE INDEX idx_entries_one_active
        ON Entries(path_id, name)
        WHERE is_active = 1;

CREATE INDEX idx_entries_version
        ON Entries(first_version);

CREATE INDEX idx_heldversions_destination
        ON HeldVersions(dest_id, version_id);

CREATE INDEX idx_keywraps_recipient ON KeyWraps(recipient_id);

CREATE INDEX idx_packcopies_destination ON PackCopies(dest_id, pack_id);

CREATE UNIQUE INDEX idx_packentries_encoding ON PackEntries(enc_id, pack_id);

CREATE INDEX idx_packreads_pack ON PackReads(pack_id);

CREATE UNIQUE INDEX idx_packs_hash ON Packs(hash);

CREATE INDEX idx_packs_orphaned ON Packs(pack_id) WHERE orphaned = 1;

CREATE INDEX idx_publicationheads_destination
        ON PublicationHeads(dest_id, gen);

CREATE INDEX idx_publicationheads_pending
        ON PublicationHeads(dest_id, gen) WHERE state = 'pending';

CREATE INDEX idx_publicationheads_retained
        ON PublicationHeads(dest_id, gen) WHERE retained = 1;

CREATE INDEX idx_versions_completed
            ON Versions(coalesce(as_of, completed_at) DESC, version_id DESC)
            WHERE completed_at IS NOT NULL;

CREATE INDEX idx_versions_kept ON Versions(version_id) WHERE completed_at IS NOT NULL;

CREATE UNIQUE INDEX idx_versions_label ON Versions(label) WHERE label IS NOT NULL;

CREATE INDEX idx_writeintents_destination ON WriteIntents(dest_id, pack_id);

CREATE TRIGGER archive_publication_heads BEFORE DELETE ON Destinations
    WHEN OLD.ident IS NOT NULL
    BEGIN
        INSERT INTO ArchivedPublicationHeads (ident, layout, gen, head_digest)
        SELECT OLD.ident, CASE
            WHEN OLD.kind = 'detached' AND OLD.target GLOB 'detached-s3:*' THEN 's3'
            WHEN OLD.kind = 'detached' THEN 'filesystem'
            ELSE OLD.kind
        END, gen, head_digest
        FROM PublicationHeads WHERE dest_id = OLD.dest_id;
    END;

CREATE TRIGGER destination_credit_floor BEFORE UPDATE OF acked_gen ON DestinationAttempts
    WHEN NEW.acked_gen > (SELECT floor_gen FROM Destinations WHERE dest_id = NEW.dest_id)
    BEGIN
        SELECT RAISE(ABORT, 'destination credit exceeds the floor');
    END;

CREATE TRIGGER destination_floor_credit BEFORE UPDATE OF floor_gen ON Destinations
    WHEN NEW.floor_gen < (SELECT acked_gen FROM DestinationAttempts WHERE dest_id = NEW.dest_id)
    BEGIN
        SELECT RAISE(ABORT, 'destination floor is below the credited head');
    END;

CREATE TRIGGER destination_initial_attempt AFTER INSERT ON Destinations
    BEGIN
        INSERT INTO DestinationAttempts(dest_id) VALUES (NEW.dest_id);
    END;

CREATE TRIGGER ends_close_entry AFTER INSERT ON Ends
    BEGIN
        SELECT CASE WHEN NEW.last_version <
            (SELECT first_version FROM Entries WHERE entry_id = NEW.entry_id)
        THEN RAISE(ABORT, 'entry ends before it starts') END;
        UPDATE Entries SET is_active = 0 WHERE entry_id = NEW.entry_id;
    END;

CREATE VIEW ContentIdentities(content_id, identity) AS
    SELECT f.content_id, CASE f.form
        WHEN 0 THEN x'00'
        WHEN 1 THEN CAST(x'01' || c.hash AS BLOB)
        WHEN 2 THEN CAST(x'02' || f.hash AS BLOB)
    END
    FROM Contents AS f LEFT JOIN Chunks AS c USING (chunk_id);

CREATE VIEW ContentMap(content_id, seq, chunk_id, offset) AS
    SELECT content_id, seq, chunk_id, offset FROM ContentChunks
    UNION ALL
    SELECT content_id, 0, chunk_id, 0 FROM Contents WHERE form = 1;

CREATE VIEW DestinationState AS
        SELECT d.*, a.acked_gen, a.acked_state_digest, a.publication_fresh,
               a.pack_hold_dirty, a.prune_barrier_gen
        FROM Destinations AS d LEFT JOIN DestinationAttempts AS a USING (dest_id);

CREATE VIEW EntryContents(entry_id, content_id) AS
    SELECT entry_id, content_id FROM Entries WHERE content_id IS NOT NULL
    UNION ALL
    SELECT e.entry_id, ac.content_id FROM AttributeContents AS ac
    JOIN Entries AS e ON e.attrs_id = ac.set_id;

CREATE VIEW LiveChunks(chunk_id) AS
    WITH needed_contents AS MATERIALIZED (SELECT content_id FROM LiveContents)
    SELECT f.chunk_id FROM needed_contents
    CROSS JOIN Contents AS f USING (content_id) WHERE f.form = 1
    UNION
    SELECT cc.chunk_id FROM needed_contents CROSS JOIN ContentChunks AS cc USING (content_id);

CREATE VIEW LiveContents(content_id) AS
    WITH selected AS MATERIALIZED (SELECT e.content_id, e.attrs_id FROM LiveEntries
    CROSS JOIN Entries AS e USING (entry_id)),
            sets AS (SELECT DISTINCT attrs_id AS set_id FROM selected WHERE attrs_id IS NOT NULL)
            SELECT content_id FROM selected WHERE content_id IS NOT NULL
            UNION
            SELECT ac.content_id FROM sets CROSS JOIN AttributeContents AS ac USING (set_id);

CREATE VIEW LiveEntries(entry_id) AS
    SELECT e.entry_id FROM Entries AS e LEFT JOIN Ends AS x USING (entry_id)
    WHERE (SELECT v.version_id FROM Versions AS v
                WHERE v.version_id >= e.first_version
                  AND v.completed_at IS NOT NULL
                ORDER BY v.version_id LIMIT 1) <= coalesce(x.last_version, 9223372036854775807);

CREATE VIEW VersionSeals AS
        SELECT HeldVersions.version_id, HeldVersions.dest_id
        FROM HeldVersions
        JOIN DestinationAttempts ON DestinationAttempts.dest_id = HeldVersions.dest_id
        WHERE DestinationAttempts.acked_gen >= HeldVersions.seal_gen;

CREATE TABLE SessionIdents (
    ident BLOB PRIMARY KEY CHECK (length(ident) = 16)
) STRICT, WITHOUT ROWID;

CREATE TABLE Format1State (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    backup_id BLOB NOT NULL CHECK (length(backup_id) = 32),
    term INTEGER NOT NULL CHECK (term BETWEEN 1 AND 4294967295),
    term_salt BLOB NOT NULL CHECK (length(term_salt) = 32),
    first_gen INTEGER NOT NULL CHECK (first_gen BETWEEN 1 AND 4611686018427387904),
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    writer_digest BLOB NOT NULL CHECK (length(writer_digest) = 32),
    open_ident BLOB REFERENCES SessionIdents(ident),
    seen_gen INTEGER NOT NULL DEFAULT 0 CHECK (seen_gen BETWEEN 0 AND 4611686018427387904),
    outranked INTEGER NOT NULL DEFAULT 0 CHECK (outranked IN (0, 1)),
    changing_recipient INTEGER REFERENCES Recipients(recipient_id) CHECK (changing_recipient > 0),
    changing_certificate BLOB CHECK (length(changing_certificate) = 32),
    CHECK ((changing_recipient IS NULL) = (changing_certificate IS NULL))
) STRICT;

CREATE TABLE Sessions (
    session_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (session_id > 0),
    ident BLOB NOT NULL UNIQUE REFERENCES SessionIdents(ident),
    created_at INTEGER NOT NULL,
    term INTEGER NOT NULL CHECK (term BETWEEN 1 AND 4294967295),
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295)
) STRICT;

CREATE TABLE SessionWraps (
    session_id INTEGER NOT NULL REFERENCES Sessions(session_id),
    recipient_id INTEGER NOT NULL REFERENCES Recipients(recipient_id),
    enc BLOB NOT NULL CHECK (length(enc) = 1120),
    wrapped BLOB NOT NULL CHECK (length(wrapped) = 48),
    PRIMARY KEY (session_id, recipient_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX idx_sessionwraps_recipient ON SessionWraps(recipient_id);

CREATE UNIQUE INDEX idx_keys_without_session ON Keys(ident) WHERE session_id IS NULL;

CREATE TABLE Format1Publications (
    gen INTEGER PRIMARY KEY CHECK (gen BETWEEN 1 AND 4611686018427387904),
    term INTEGER NOT NULL CHECK (term BETWEEN 1 AND 4294967295),
    term_salt BLOB NOT NULL CHECK (length(term_salt) = 32),
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    parent BLOB NOT NULL CHECK (length(parent) = 32),
    published_at INTEGER NOT NULL,
    latest_version INTEGER CHECK (latest_version >= 0),
    image_commitment BLOB CHECK (length(image_commitment) = 32),
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
    CHECK ((latest_version IS NULL) = (image_commitment IS NULL)),
    CHECK (NOT acknowledged OR image_commitment IS NOT NULL)
) STRICT;

CREATE TABLE Format1PublicationHeads (
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    gen INTEGER NOT NULL REFERENCES Format1Publications(gen),
    head BLOB CHECK (length(head) = 8956),
    head_hash BLOB NOT NULL CHECK (length(head_hash) = 32),
    manifest_hash BLOB CHECK (length(manifest_hash) = 32),
    manifest_len INTEGER CHECK (manifest_len BETWEEN 114 AND 1099511627776),
    baseline_hash BLOB CHECK (length(baseline_hash) = 32),
    stage TEXT UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('pending', 'acknowledged', 'cancelled')),
    sent INTEGER NOT NULL DEFAULT 0 CHECK (sent IN (0, 1)),
    PRIMARY KEY (dest_id, gen),
    CHECK ((stage IS NULL) = (head IS NULL) AND (stage IS NULL) = (baseline_hash IS NULL)),
    CHECK ((manifest_hash IS NULL) = (manifest_len IS NULL)),
    CHECK (state != 'pending' OR stage IS NOT NULL),
    CHECK (stage IS NULL OR manifest_hash IS NOT NULL),
    CHECK (state != 'cancelled' OR (sent = (manifest_hash IS NOT NULL) AND stage IS NULL))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX idx_format1_pending ON Format1PublicationHeads(dest_id) WHERE state='pending';

CREATE TABLE Format1PublicationPieces (
    dest_id INTEGER NOT NULL,
    gen INTEGER NOT NULL,
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    len INTEGER NOT NULL CHECK (len BETWEEN 25 AND 2097152),
    staged INTEGER NOT NULL CHECK (staged IN (0, 1)),
    PRIMARY KEY (dest_id, gen, hash),
    FOREIGN KEY (dest_id, gen) REFERENCES Format1PublicationHeads(dest_id, gen) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE Format1Removals (
    recipient_id INTEGER PRIMARY KEY REFERENCES Recipients(recipient_id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295)
) STRICT;
