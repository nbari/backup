# The 0.5.1 upgrade fixture

Frozen once at `dbecdd6387bfab03ed2be413688580eb7b338543` (tag `0.5.1`),
Linux x86_64, rustc 1.100.1 (20ddd0171), cargo 1.100.1 (3acc79c0c).
Never replace this capture. The checkout test reads it at run time and
pins `SHA256SUMS` itself. Neither an ordinary test nor a fixture maintenance
test generates it. The crate archive excludes this directory; build the
archive, but run compatibility tests from a checkout.

## Reading the capture

* `data/t.db` is the standalone format-48 snapshot. `t.expected` is the
  release listing of the live catalog, including rows and high-water marks.
  Compare before relocating anything. Copy `.t.publish` by that exact name
  into private configuration (both directories mode 0700).
* `address.json` maps each destination ID to its original target, namespace,
  authenticated marker identity, heads and object sets. Keys under
  `current/ID/` are relative to the namespace, including on `mock/bucket`.
  The disk has an extra unreferenced manifest; preserve it. Digests in
  this map are BLAKE3. Use `modified` (Unix seconds, the loopback listing
  time) for replayed objects, not checkout mtimes.
* For ordinary replay use **only current**. Generations 8 and 9 are the
  retained witnesses at each site; the heads at each generation are
  siblings. Only for older-head cleanup add `candidate/ID/` (generation
  1 and its entire publication closure, before the recipient add).
  Change only the targets on a disposable copy. A recovery witness needs
  the recorded logical address, not a rewritten publication.
* `source_hex` is the absolute source root. `1.json` through `6.json` map
  relative path bytes (hex, empty for the root) to observed kind, decimal
  mode, uid/gid, `[seconds,nanoseconds]`, file or symlink bytes in hex and
  hard-link sets. From version 3 the unread mount keeps its version-2 tree.
  Versions 2, 3, 4 and 6 survived daily retention. Two disk deletes settled;
  the corresponding S3 copies are retiring with barrier 8 and pending intents.
* Use only the public test vectors `FOUNDING_PHRASE` and `OTHER_PHRASE` in
  `src/engine/catalog_pages/testing.rs`. No key cache or client config is
  saved. D compares migrations, restores and recovery; E exercises the
  working backup and readers after upgrade.

## Capture recipe

These commands describe the one-time construction, **not** a way to
refresh the fixture. For an independent experiment use an empty output
directory as below. Random keys, directory names, filesystem observations
and times mean a new capture will have different digests. Run as the same
user on a filesystem with hard links and nanosecond times. Use a clean,
detached release worktree. The patch selects the known founding input
only under `cfg(test)`, exposes the release listing to the test, observes
the existing mixed history and counts the exact stop. It changes no
writer format. Do not run other tests with this patch installed.

```sh
set -eu
fixture=/home/devops/projects/backup-wt-60s/tests/fixtures/compat/0.5.1
out=$(mktemp -d)
cp -R "$fixture"/capture.rs.in "$fixture"/capture "$fixture"/wiring.patch "$fixture"/README.md "$out/"
export CAPTURE_051="$out/data"
export CARGO_TARGET_DIR=/home/devops/projects/backup-design/night/target-051
cd /home/devops/projects/backup-wt-051
test "$(git rev-parse HEAD)" = dbecdd6387bfab03ed2be413688580eb7b338543
test -z "$(git status --porcelain)"
umask 0022
driver=src/engine/prune/packs/tests/live_faults/migration_fixture
git apply --unidiff-zero "$out/wiring.patch"
mkdir -p "$driver/capture"
for src in capture.rs capture/address.rs capture/accept.rs; do
    cp "$out/$src.in" "$driver/$src"
done
cargo test --locked --lib capture_release -- --ignored --nocapture
cargo test --locked --lib accept_release -- --ignored --nocapture
git apply -R --unidiff-zero "$out/wiring.patch"
rm "$driver/capture.rs" "$driver/capture/address.rs" "$driver/capture/accept.rs"
rmdir "$driver/capture" "$driver"
test -z "$(git status --porcelain)"
cd "$out"
find . -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
sha256sum -c SHA256SUMS
```

The first process seeds a mixed pack, adds the second recipient after
version 1, and stops at the second `BeforePackRequest`. The second starts
with an empty loopback bucket and checks that the original directory is
gone. It compares the listing before editing targets, opens both identities
and all live wraps, and checks every retained tree from each site alone
with each phrase. It then adds the candidates, assembles all six images,
proves both retained pairs and removes just the candidates on the copies.
