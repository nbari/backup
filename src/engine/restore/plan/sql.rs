//! Queries against the restore plan and its read-only catalog.

use crate::db::sqlite::contents::content_number;

macro_rules! queries {
    ($($name:ident = $statement:expr;)+) => {
        $(pub(super) const $name: &str = $statement;)+

        #[cfg(test)]
        pub(super) const ALL: &[(&str, &str)] = &[$((stringify!($name), $name)),+];
    };
}

pub(super) const MANIFESTS: &[&str] = &[FILE_SIZES, COPY_MANIFESTS];
pub(super) const LOCATIONS: &[&str] = &[
    COPY_CHUNKS,
    COPY_LOCATIONS,
    COPY_PACKS,
    COPY_HOLDERS,
    COPY_RETIRING,
    FIND_FIRST_HOLDERS,
    FIND_CHUNK_HOLDERS,
    PREFER_PACKS,
    RECORD_FILE_PACKS,
    COUNT_FILE_PACKS,
    RANK_PACKS,
    RANK_HOLDERS,
    RANK_RETIRING,
];
pub(super) const CLEAR_LOCATIONS: &[&str] = &[
    CLEAR_LOCATION_ROWS,
    CLEAR_PACK_ROWS,
    CLEAR_HOLDER_ROWS,
    CLEAR_RETIRING_ROWS,
    CLEAR_FILE_PACK_ROWS,
];

queries! {
    CATALOG_FORMAT = "PRAGMA catalog.user_version";
    CLEAR_LOCATION_ROWS = "DELETE FROM RestoreLocations";
    CLEAR_PACK_ROWS = "DELETE FROM RestorePacks";
    CLEAR_HOLDER_ROWS = "DELETE FROM RestoreHolders";
    CLEAR_RETIRING_ROWS = "DELETE FROM RestoreRetiring";
    CLEAR_FILE_PACK_ROWS = "DELETE FROM RestoreFilePacks";
    CLEAR_BINDINGS = "DELETE FROM RestoreBindings";
    ADD_BINDING = "INSERT INTO RestoreBindings(catalog, source) VALUES (?1, ?2)";
    SOURCE_BOUND = "SELECT EXISTS (SELECT 1 FROM RestoreBindings WHERE source = ?1)";
    FILE_SIZES = concat!(
        "UPDATE RestoreFiles AS f SET (content, form, size, remaining) =
            (SELECT content_id, form, size, chunks FROM Contents WHERE content_id = ",
        content_number!("f.hash"), ")"
    );

    // A valid sequence has exactly the recorded number of slots, starts at
    // zero and places each chunk directly after its predecessor.
    COPY_MANIFESTS = "INSERT INTO RestoreWork(file, seq, offset, chunk)
        SELECT f.id, cc.seq, cc.offset, cc.chunk_id
        FROM RestoreFiles f CROSS JOIN ContentChunks cc ON cc.content_id = f.content
        CROSS JOIN Chunks c USING (chunk_id)
        WHERE f.form = 2 AND cc.seq >= 0 AND (
            (cc.seq = 0 AND cc.offset = 0) OR (cc.seq > 0 AND cc.offset = (
                SELECT prev.offset + p.size FROM ContentChunks prev CROSS JOIN Chunks p USING (chunk_id)
                WHERE prev.content_id = cc.content_id AND prev.seq = cc.seq - 1
            ))
        )
        UNION ALL
        SELECT f.id, 0, 0, ct.chunk_id FROM RestoreFiles f
        CROSS JOIN Contents ct ON ct.content_id = f.content
        CROSS JOIN Chunks c USING (chunk_id) WHERE f.form = 1";

    INVALID_MANIFESTS = "SELECT f.id FROM RestoreFiles f
        WHERE f.id > ?1 AND (size IS NULL OR (f.form != 2 AND EXISTS (
            SELECT 1 FROM ContentChunks WHERE content_id = f.content
        )) OR (remaining, remaining - 1, size) != (
            SELECT count(*), coalesce(max(w.seq), -1), coalesce(max(w.offset + c.size), 0)
            FROM RestoreWork w CROSS JOIN Chunks c ON c.chunk_id = w.chunk WHERE w.file = f.id
        )) ORDER BY f.id LIMIT 64";

    REJECT_MANIFEST = "UPDATE RestoreFiles
        SET error = CASE WHEN size IS NULL THEN 'cannot read the content manifest'
                         ELSE 'the content manifest is incomplete or out of order' END,
            remaining = -1 WHERE id = ?1";

    COPY_CHUNKS = "INSERT INTO RestoreChunks(chunk, hash, size)
        SELECT w.chunk, c.hash, c.size FROM RestoreWork w INDEXED BY restore_by_chunk
        CROSS JOIN Chunks c ON c.chunk_id = w.chunk GROUP BY w.chunk";

    COPY_LOCATIONS = "INSERT INTO RestoreLocations
        SELECT pe.pack_id, pe.offset, e.enc_id, e.chunk_id, e.enc_len, e.enc_hash, e.key_id, e.seq, e.codec
        FROM RestoreChunks c CROSS JOIN Encodings e ON e.chunk_id = c.chunk
        CROSS JOIN PackEntries pe USING (enc_id)";

    REFRESH_LOCATIONS = "INSERT INTO RestoreLocations
        SELECT pe.pack_id, pe.offset, e.enc_id, e.chunk_id, e.enc_len, e.enc_hash, e.key_id, e.seq, e.codec
        FROM RestoreChunks c CROSS JOIN Encodings e ON e.chunk_id = c.chunk
        CROSS JOIN PackEntries pe USING (enc_id) WHERE EXISTS (
            SELECT 1 FROM RestoreWork w INDEXED BY restore_by_chunk
            CROSS JOIN RestoreFiles f ON f.id = w.file WHERE w.chunk = c.chunk
              AND (f.remaining > 0 OR f.remaining = -2 OR f.parked IS NOT NULL)
        )";

    REBASE_LOCATIONS = "INSERT INTO RestoreLocations
        SELECT pe.pack_id, pe.offset, e.enc_id, c.chunk, e.enc_len, e.enc_hash, e.key_id, e.seq, e.codec
        FROM RestoreChunks c CROSS JOIN Chunks actual ON actual.hash = c.hash
        CROSS JOIN Encodings e ON e.chunk_id = actual.chunk_id
        CROSS JOIN PackEntries pe USING (enc_id) WHERE EXISTS (
            SELECT 1 FROM RestoreWork w INDEXED BY restore_by_chunk
            CROSS JOIN RestoreFiles f ON f.id = w.file WHERE w.chunk = c.chunk
              AND (f.remaining > 0 OR f.remaining = -2 OR f.parked IS NOT NULL)
        )";

    COPY_PACKS = "INSERT INTO RestorePacks(id, hash, len, priority, weight, queued)
        SELECT p.pack_id, p.hash, p.len, 9223372036854775807, 0,
        EXISTS (SELECT 1 FROM RestoreBindings b WHERE NOT EXISTS (
            SELECT 1 FROM PackCopies pc WHERE pc.pack_id = p.pack_id
                AND pc.dest_id = b.catalog AND pc.state != 'deleted'
        ) AND NOT EXISTS (SELECT 1 FROM RestoreTried t WHERE t.hash = p.hash
            AND t.dest = b.source AND t.tier = 2))
        FROM RestoreLocations loc CROSS JOIN Packs p ON p.pack_id = loc.pack GROUP BY loc.pack";

    ADD_READER = "INSERT INTO RestoreReaders(dest) VALUES (?1)";

    READER_DOWN = "UPDATE RestoreReaders SET down = 1 WHERE dest = ?1";

    COPY_HOLDERS = "INSERT INTO RestoreHolders(pack, dest, state, generation, queued)
        SELECT pc.pack_id, b.source, pc.state, pc.recorded_gen,
        NOT EXISTS (SELECT 1 FROM RestoreTried t WHERE t.hash = p.hash
            AND t.dest = b.source AND t.tier = 0 AND t.state = pc.state
            AND t.generation = pc.recorded_gen) FROM RestorePacks p
        CROSS JOIN PackCopies pc ON pc.pack_id = p.id
        CROSS JOIN RestoreBindings b ON b.catalog = pc.dest_id
        CROSS JOIN RestoreReaders r ON r.dest = b.source
        WHERE pc.state IN ('uploaded', 'verified')";

    COPY_RETIRING = "INSERT INTO RestoreRetiring(pack, dest, state, generation, queued)
        SELECT pc.pack_id, b.source, pc.state, pc.recorded_gen,
        NOT EXISTS (SELECT 1 FROM RestoreTried t WHERE t.hash = p.hash
            AND t.dest = b.source AND t.tier = 1 AND t.state = pc.state
            AND t.generation = pc.recorded_gen) FROM RestorePacks p
        CROSS JOIN PackCopies pc ON pc.pack_id = p.id
        CROSS JOIN RestoreBindings b ON b.catalog = pc.dest_id
        CROSS JOIN RestoreReaders r ON r.dest = b.source
        WHERE pc.state = 'retiring'";

    FIND_FIRST_HOLDERS = "UPDATE RestorePacks AS p SET first_holder = (
            SELECT min(h.dest) FROM RestoreHolders h WHERE h.pack = p.id
        )";

    FIND_CHUNK_HOLDERS = "UPDATE RestoreChunks AS c SET first_holder = (
            SELECT min(p.first_holder) FROM RestoreLocations loc
            CROSS JOIN RestorePacks p ON p.id = loc.pack WHERE loc.chunk = c.chunk
        )";

    // Walk the chunk's encodings in order to break ties, including when
    // the chunk has no counted holder.
    PREFER_PACKS = "UPDATE RestoreChunks AS c SET preferred_pack = (
            SELECT loc.pack FROM RestoreLocations loc CROSS JOIN RestorePacks p ON p.id = loc.pack
            WHERE loc.chunk = c.chunk AND p.first_holder IS c.first_holder
            ORDER BY loc.encoding, loc.pack LIMIT 1
        )";

    // The indexed pairs keep shared chunks from counting a pack twice for
    // one file. Each pack takes its shortest file span and its single-pack count.
    RECORD_FILE_PACKS = "INSERT OR IGNORE INTO RestoreFilePacks
        SELECT w.file, c.preferred_pack FROM RestoreWork w
        CROSS JOIN RestoreChunks c USING (chunk) WHERE c.preferred_pack IS NOT NULL";

    COUNT_FILE_PACKS = "UPDATE RestoreFiles AS f SET packs = (
            SELECT count(*) FROM RestoreFilePacks u WHERE u.file = f.id
        )";

    RANK_PACKS = "UPDATE RestorePacks AS p SET (priority, weight) = (
            SELECT coalesce(min(f.packs), 9223372036854775807), coalesce(sum(f.packs = 1), 0)
            FROM RestoreFilePacks u CROSS JOIN RestoreFiles f ON f.id = u.file WHERE u.pack = p.id
        )";

    ADD = "INSERT INTO RestoreFiles(id, hash) VALUES (?1, ?2)";

    RANK_HOLDERS = "UPDATE RestoreHolders AS h SET (priority, weight) = (
            SELECT priority, weight FROM RestorePacks p WHERE p.id = h.pack
        )";

    RANK_RETIRING = "UPDATE RestoreRetiring AS h SET (priority, weight) = (
            SELECT priority, weight FROM RestorePacks p WHERE p.id = h.pack
        )";

    NEXT_COUNTED = "SELECT p.id, p.hash, p.len, r.dest, 0, h.state, h.generation
        FROM RestoreReaders r CROSS JOIN RestorePacks p ON p.id = (
            SELECT h.pack FROM RestoreHolders h WHERE h.queued AND h.dest = r.dest
            ORDER BY h.priority, h.weight DESC, h.pack LIMIT 1
        ) CROSS JOIN RestoreHolders h ON h.pack = p.id AND h.dest = r.dest
        ORDER BY r.down, r.dest LIMIT 1";

    NEXT_RETIRING = "SELECT p.id, p.hash, p.len, r.dest, 1, h.state, h.generation
        FROM RestoreReaders r CROSS JOIN RestorePacks p ON p.id = (
            SELECT h.pack FROM RestoreRetiring h WHERE h.queued AND h.dest = r.dest
            ORDER BY h.priority, h.weight DESC, h.pack LIMIT 1
        ) CROSS JOIN RestoreRetiring h ON h.pack = p.id AND h.dest = r.dest
        ORDER BY r.down, r.dest LIMIT 1";

    NEXT_UNRECORDED = "SELECT id, hash, len, NULL, 0, NULL, NULL FROM RestorePacks
        WHERE queued ORDER BY priority, weight DESC, id LIMIT 1";

    DEQUEUE_HOLDER = "UPDATE RestoreHolders SET queued = 0 WHERE pack = ?1 AND dest = ?2";

    DEQUEUE_RETIRING = "UPDATE RestoreRetiring SET queued = 0 WHERE pack = ?1 AND dest = ?2";

    DEQUEUE_PACK = "UPDATE RestorePacks SET queued = 0 WHERE id = ?1";

    RECORD_TRIED = "INSERT OR IGNORE INTO RestoreTried(hash, dest, tier, state, generation)
        VALUES (?1, ?2, ?3, ?4, ?5)";

    OFF_RECORD_UNTRIED = "SELECT NOT EXISTS (SELECT 1 FROM RestoreTried
        WHERE hash = ?1 AND dest = ?2 AND tier = 2)";

    OFF_RECORD_SUCCESS = "INSERT OR IGNORE INTO RestoreTried(hash, dest, tier, state, generation)
        VALUES (?1, ?2, 2, 'off-record-done', 0)";

    REPLAYABLE_OFF_RECORD = "SELECT dest FROM RestoreTried
        WHERE hash = ?1 AND tier = 2 AND state = 'off-record-done' ORDER BY dest";

    REPLAY_PACK_HASH = "SELECT hash FROM RestorePacks WHERE id = ?1";

    REPLAY_OFF_RECORD = "DELETE FROM RestoreTried WHERE
        hash = ?1 AND dest = ?2 AND tier = 2 AND state = ?3 AND generation = 0";

    UNTRIED = "SELECT EXISTS (
        SELECT 1 FROM RestoreHolders h
        CROSS JOIN RestoreLocations l ON l.pack = h.pack
        CROSS JOIN RestoreChunks c ON c.chunk = l.chunk
        WHERE h.queued AND NOT c.done
        UNION ALL SELECT 1 FROM RestoreRetiring h
        CROSS JOIN RestoreLocations l ON l.pack = h.pack
        CROSS JOIN RestoreChunks c ON c.chunk = l.chunk
        WHERE h.queued AND NOT c.done
        UNION ALL SELECT 1 FROM RestorePacks p
        CROSS JOIN RestoreLocations l ON l.pack = p.id
        CROSS JOIN RestoreChunks c ON c.chunk = l.chunk
        WHERE p.queued AND NOT c.done LIMIT 1)";

    QUEUE_HOLDERS = "UPDATE RestoreHolders SET queued = ?2 WHERE pack = ?1";

    QUEUE_RETIRING = "UPDATE RestoreRetiring SET queued = ?2 WHERE pack = ?1";

    NEEDS_PACK = "SELECT EXISTS (
        SELECT 1 FROM RestoreLocations l CROSS JOIN RestoreChunks c USING (chunk)
        WHERE l.pack = ?1 AND NOT c.done
    )";

    // Size the next request after decoding any chunks the packs share.
    PREFETCH_OVERLAPS = "SELECT EXISTS (
        SELECT 1 FROM RestoreLocations l CROSS JOIN RestoreChunks c USING (chunk)
        WHERE l.pack = ?1 AND NOT c.done AND EXISTS (
            SELECT 1 FROM RestoreLocations have
            WHERE have.chunk = l.chunk AND have.pack = ?2
        )
    )";

    HOLDER = "SELECT EXISTS (SELECT 1 FROM RestoreHolders WHERE pack = ?1 AND dest = ?2)";

    RETIRING_HOLDER = "SELECT EXISTS (SELECT 1 FROM RestoreRetiring WHERE pack = ?1 AND dest = ?2)";

    BYTES_NEEDED = "SELECT coalesce(sum(len), 0) FROM (
            SELECT DISTINCT l.offset, l.len FROM RestoreLocations l INDEXED BY restore_location_lengths
            CROSS JOIN RestoreChunks c USING (chunk)
            WHERE l.pack = ?1 AND NOT c.done
        )";

    ENCODINGS = "SELECT l.offset, l.encoding, l.chunk, c.hash, c.size, l.len, l.hash, l.key_id, l.seq,
        l.codec
        FROM RestoreLocations l JOIN RestoreChunks c USING (chunk)
        WHERE l.pack = ?1 AND (l.offset, l.encoding) > (?2, ?3)
          AND l.offset < ?4 AND l.offset >= ?5 AND NOT c.done
        ORDER BY l.offset, l.encoding LIMIT 64";

    RECORD_INVALID_LOCATIONS = "INSERT OR IGNORE INTO RestoreErrors
        SELECT chunk, 2, CASE WHEN len NOT BETWEEN ?2 AND ?3
            THEN 'invalid encoding length ' || len ELSE 'encoding range is outside pack' END
        FROM RestoreLocations WHERE pack = ?1 AND
           (len NOT BETWEEN ?2 AND ?3 OR offset < 0 OR offset > ?4 - len)";

    DROP_INVALID_LOCATIONS = "DELETE FROM RestoreLocations WHERE pack = ?1 AND
        (len NOT BETWEEN ?2 AND ?3 OR offset < 0 OR offset > ?4 - len)";

    OCCURRENCE = "SELECT w.file, w.seq, w.offset FROM RestoreWork w
        JOIN RestoreFiles f ON f.id = w.file
        WHERE w.chunk = ?1 AND (w.file, w.seq) > (?2, ?3) AND f.remaining > 0 AND w.written IS NULL
        ORDER BY w.file, w.seq LIMIT 1";

    WRITE_OCCURRENCE = "UPDATE RestoreWork SET written = ?3 WHERE file = ?1 AND seq = ?2";

    COUNT_WRITTEN = "UPDATE RestoreFiles SET remaining = remaining - 1, unrecorded = unrecorded OR ?2
        WHERE id = ?1";

    DATA_EXTENTS = "SELECT w.seq, w.offset, c.size FROM RestoreWork w JOIN RestoreChunks c USING (chunk)
        WHERE w.file = ?1 AND w.seq > ?2 AND w.written ORDER BY w.seq LIMIT 64";

    LOST_SEED = "UPDATE RestoreFiles SET remaining = -2, path_index = ?2, parked = NULL WHERE id = ?1";

    HAS_RETRIES = "SELECT EXISTS (SELECT 1 FROM RestoreFiles WHERE remaining = -2)";

    LOST_FILES = "SELECT id FROM RestoreFiles WHERE remaining = -2 AND id > ?1
        ORDER BY id LIMIT 64";

    RETRY_WORK = "UPDATE RestoreWork SET written = NULL WHERE file = ?1";

    RETRY_CHUNKS = "SELECT c.chunk FROM RestoreChunks c
        WHERE c.chunk > ?1 AND c.done AND EXISTS (
            SELECT 1 FROM RestoreWork w CROSS JOIN RestoreFiles f ON f.id = w.file
            WHERE w.chunk = c.chunk AND f.remaining = -2
        ) ORDER BY c.chunk LIMIT 64";

    RESET_CHUNK = "UPDATE RestoreChunks SET done = 0 WHERE chunk = ?1";

    RETRY_PACKS = "SELECT p.id FROM RestorePacks p WHERE p.id > ?1 AND NOT p.queued AND EXISTS (
            SELECT 1 FROM RestoreLocations l CROSS JOIN RestoreWork w USING (chunk)
            CROSS JOIN RestoreFiles f ON f.id = w.file WHERE l.pack = p.id AND f.remaining = -2
        ) ORDER BY p.id LIMIT 64";

    QUEUE_PACK = "UPDATE RestorePacks SET queued = 1 WHERE id = ?1";

    RETRY_FILE = "UPDATE RestoreFiles AS f SET unrecorded = 0, remaining = (
            SELECT count(*) FROM RestoreWork WHERE file = f.id
        ) WHERE id = ?1";

    COMPLETE = "UPDATE RestoreChunks SET done = 1 WHERE chunk = ?1";

    DONE = "SELECT done FROM RestoreChunks WHERE chunk = ?1";

    CHUNK_ERROR = "INSERT OR IGNORE INTO RestoreErrors VALUES (?1, ?2, ?3)";

    RANGE_ERROR = "INSERT OR IGNORE INTO RestoreErrors
        SELECT l.chunk, ?4, ?5 FROM RestoreLocations l JOIN RestoreChunks c USING (chunk)
        WHERE l.pack = ?1 AND l.offset >= ?2 AND l.offset < ?3 AND NOT c.done";

    SKIP = "UPDATE RestoreFiles SET remaining = -1, path_index = ?2, parked = NULL WHERE id = ?1";

    FILE_ERROR = "UPDATE RestoreFiles SET remaining = -1, error = ?2 WHERE id = ?1";

    FILE_CHUNKS = "SELECT chunk FROM RestoreWork WHERE file = ?1";

    RELEASE_UNUSED_CHUNK = "UPDATE RestoreChunks AS c SET done = 1
        WHERE c.chunk = ?1 AND NOT c.done AND NOT EXISTS (
            SELECT 1 FROM RestoreWork w CROSS JOIN RestoreFiles f ON f.id = w.file
            WHERE w.chunk = c.chunk AND f.remaining > 0
        )";

    SEED_INODE = "INSERT INTO RestoreInodes VALUES (?1, ?2)";

    SEED_FILE = "UPDATE RestoreFiles SET path_index = ?2, parked = ?3 WHERE id = ?1";

    TAKE_SEED = "UPDATE RestoreFiles SET parked = NULL WHERE id = ?1";

    RELEASE_INODE = "DELETE FROM RestoreInodes WHERE inode = ?1";

    IS_STAGED = "SELECT EXISTS (SELECT 1 FROM RestoreInodes WHERE inode = ?1)";

    FILE = "SELECT id, size, path_index, parked, unrecorded, error FROM RestoreFiles
        WHERE id = ?1";

    READY = "SELECT id, size, path_index, parked, unrecorded, error FROM RestoreFiles
        WHERE remaining = 0 ORDER BY id LIMIT 1";

    PENDING = "SELECT id, coalesce(size, 0), path_index, parked, unrecorded, error
        FROM RestoreFiles ORDER BY id LIMIT 1";

    HAS_PENDING_CONTENT = "SELECT EXISTS (SELECT 1 FROM RestoreFiles INDEXED BY restore_replan
        WHERE remaining > 0 OR remaining = -2 LIMIT 1)";

    PARKED = "SELECT id, size, path_index, parked, unrecorded, error FROM RestoreFiles
        WHERE id > ?1 AND parked IS NOT NULL ORDER BY id LIMIT 1";

    FORGET_INODES = "DELETE FROM RestoreInodes WHERE file = ?1";

    FORGET_WORK = "DELETE FROM RestoreWork WHERE file = ?1";

    FORGET_FILE = "DELETE FROM RestoreFiles WHERE id = ?1";

    MISSING = "SELECT w.chunk, w.seq, EXISTS (
            SELECT 1 FROM catalog.Chunks actual CROSS JOIN catalog.LostChunks USING (chunk_id)
            WHERE actual.hash = c.hash
        ) FROM RestoreWork w CROSS JOIN RestoreChunks c USING (chunk)
        WHERE w.file = ?1 AND w.written IS NULL ORDER BY w.seq";

    MISSING_REASON = "SELECT group_concat(reason, '; ') FROM (
            SELECT reason FROM RestoreErrors WHERE chunk = ?1 ORDER BY priority, reason LIMIT 16
        )";
}
