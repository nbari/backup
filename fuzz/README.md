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
