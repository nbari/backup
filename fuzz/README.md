# Format 1 parser fuzzing

The seeds are from the key fixtures. Each target exercises the parsers in
its input family. Longer writer and key-file strings need room to reach
certificate validation.

Run this loop from the repository root.

```sh
export CARGO_BUILD_JOBS=8
for target in words public_text secret_text wire; do
  mkdir -p "fuzz/corpus/$target"
  cp "fuzz/seeds/$target/"* "fuzz/corpus/$target/"
  cargo +nightly fuzz run "$target" -- -max_total_time=60 -max_len=22000
done
```
