# Format 1 key vectors

`vectors.json` selects the key, word, wrapping, signature, text and primitive
cases from `backup-design/fresh/step1/vectors.json`. The `head` entries supply
signed messages and signatures. The byte fixtures keep their original names
and values. The head, frame and export readers have their own later steps.

`published.json` is copied verbatim from `backup-design/fresh/step1`. Its
source fields identify the English BIP-39 list and Trezor mnemonic vectors,
the BLAKE3 team's vectors, the NIST ACVP Server projections, the X-Wing draft,
the HPKE and HPKE-PQ vectors, and Appendix E of RFC 10073. The tests compare
the ordered English list from the `bip39` crate with the published list and
its SHA-256 digest, using one LF-terminated line per word for the digest.

The 200 format cases cover phrase entry, key derivation, random separation,
keyed hashes, schedules and wraps, composite signing and certificates, the
five text formats, fingerprints, and the local key file. Each published
ACVP group retains its original case count.
The seven `standard.*` entries duplicate `published.json` and are exercised
there.

The remaining original groups cover object framing and storage, chunk
encoding and file reconstruction, attribute and SQLite validation, export
payload bounds, recipient keep lists and rewrap files, and head admission
and retention. Those are exercised in their respective format steps. This
step checks the subkeys, wrap bytes, tags, and signatures used by those
objects. The small native chunk profile and native metadata are open in the
format draft and supply no key vectors.

Run the focused tests from the repository root.

```sh
RUST_BACKTRACE=1 cargo test --locked -j 8 --lib format1::
```

The release timing test measures each operation for ten seconds.

```sh
cargo test --release --locked -j 8 --lib format1::tests::timings::local_timings -- --ignored --nocapture
```
