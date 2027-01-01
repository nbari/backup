# Format 1 vectors

`vectors.json` selects cases from `backup-design/fresh/step1/vectors.json`.
The 259 cases cover credentials and key derivation, text and signatures, sealed
streams, Padmé lengths, chunk encodings, packs, and the inner framing of
pieces, manifest parts and exports. The head entries supply signed messages
and signatures. The byte fixtures keep their original names and values.

`sqlite.json` selects all 152 SQLite-related fixtures, including both SQLite images,
patched images, refusals and the head-version binding case.

`codecs.json` adds 76 marker, head, manifest, page map and object name cases.
The codec tests also use the signed heads and sealed manifests in `vectors.json`.

`omissions.json` lists the cases that are outside the three bundles, by reason.
The inventory test requires each of the 530 original case names to appear once and checks
the SHA-256 of the sorted names, with one LF per name.

`published.json` is copied verbatim from `backup-design/fresh/step1`. Its
source fields identify the English BIP-39 list and Trezor mnemonic vectors,
the BLAKE3 team's vectors, the NIST ACVP Server projections, the X-Wing draft,
the HPKE and HPKE-PQ vectors, and Appendix E of RFC 10073. The tests compare
the ordered English list from the `bip39` crate with the published list and
its SHA-256 digest, using one LF-terminated line per word for the digest.
Each published ACVP group retains its original case count. The seven
`standard.*` entries duplicate `published.json` and are exercised there.

Run the focused tests from the repository root.

```sh
CARGO_INCREMENTAL=0 cargo test --locked -j 6 --lib format1::
```

When the original vector file is available, compare every bundled case
directly with it and verify the list of omitted names.

```sh
BACKUP_FORMAT1_ORIGINAL_VECTORS=/path/to/step1/vectors.json \
  CARGO_INCREMENTAL=0 cargo test --locked -j 6 --lib format1::tests::wire_vectors::fixtures_match_original_subset -- --ignored
```

The key timing test measures each operation for ten seconds. The chunk timing
test compares five paired 1 GiB trials of each codec in 4 MiB chunks.

```sh
CARGO_INCREMENTAL=0 cargo test --release --locked -j 6 --lib format1::tests::timings::local_timings -- --ignored --nocapture
CARGO_INCREMENTAL=0 cargo test --release --locked -j 6 --lib chunk_throughput -- --ignored --nocapture
```
