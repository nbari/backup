# Format 1 parser fuzzing

The seeds come from the format fixtures. Each target exercises its own input
family. Longer writer and key-file strings need room to reach certificate
validation. The stream and pack inputs prefix the expected lengths. The
chunk target also seals mutated payloads with a fixed fixture key so input
can reach decompression. The stream and inner-frame targets stage data in
anonymous files in the working directory. The stream seed `multi` contains
both authenticated frames of `frame.multi`, prefixed by the eight-byte
big-endian sealed length. Stream and chunk inputs have room for more than
one frame.

Run these commands from the repository root.

```sh
export CARGO_BUILD_JOBS=6 CARGO_INCREMENTAL=0
for target in words public_text secret_text wire sealed_stream chunk_encoding inner_frame pack; do
  mkdir -p "fuzz/corpus/$target"
  cp "fuzz/seeds/$target/"* "fuzz/corpus/$target/"
  case "$target" in
    sealed_stream|chunk_encoding) max_len=140000 ;;
    *) max_len=22000 ;;
  esac
  cargo +nightly fuzz run "$target" -- -max_total_time=60 -max_len="$max_len"
done
```

The SQLite target takes a selector byte followed by the image bytes. Keep
the full seed lengths so mutations can reach pages beyond the header.

```sh
mkdir -p fuzz/corpus/sqlite_image
cp fuzz/seeds/sqlite_image/* fuzz/corpus/sqlite_image/
CARGO_BUILD_JOBS=5 CARGO_INCREMENTAL=0 cargo +nightly fuzz run sqlite_image -- -max_total_time=60 -max_len=145000 -timeout=10
```

The marker input prefixes the pinned backup ID. The head input prefixes that
ID and the marker, then tests a head at its canonical path. The manifest
target uses selector 0 for the stored envelope, 1 for a names map and 2 for
a content map. It recomputes the manifest hash for envelope mutations so
they can reach framing checks. The dedicated names and content map targets
take the raw map bytes without a selector. The object-name target checks the
canonical spelling of an accepted locator. The piece input prefixes the
backup ID, the piece key and the expected two-byte page count. Successful
parses must round-trip where the format is canonical.

```sh
export CARGO_BUILD_JOBS=6 CARGO_INCREMENTAL=0
for target in marker head manifest names_map content_map piece object_name; do
  mkdir -p "fuzz/corpus/$target"
  cp "fuzz/seeds/$target/"* "fuzz/corpus/$target/"
  case "$target" in
    piece) max_len=256000 ;;
    *) max_len=22000 ;;
  esac
  cargo +nightly fuzz run "$target" -- -max_total_time=60 -max_len="$max_len"
done
```
