# 0.5.6 refusal fixture

Captured once from tag `0.5.6` (`0bd96b31a4db926442382c32ab095ff52c95498a`).
From the checkout, build the tag in a temporary directory outside the tree.

```sh
stage=$(mktemp -d)
git archive 0.5.6 | tar -x -C "$stage"
(cd "$stage" && cargo build --locked --bin backup)
mkdir -p "$stage/fixture/src" "$stage/fixture/disk"
printf 'A small 0.5.6 backup.\n' > "$stage/fixture/src/hello.txt"
backup="$stage/target/debug/backup"
"$backup" -c "$stage/fixture/config" new old \
    -d "$stage/fixture/src" -t "$stage/fixture/disk"
"$backup" -c "$stage/fixture/config" run old
```

Once the commands have exited, take `config/old.db` and compress it with
`gzip -n` as `catalog.sqlite.gz`. Take
`disk/<namespace>/destination` as `marker.bin`, and
`disk/<namespace>/heads/1` as `head.bin`. The catalog has format 49.
The namespace was `bfcfa682a26f3bdfe6e041fce76f297d8`. The phrase was
`lock near valid lab address twice struggle exile shell foam fiber jelly`.
It is public and belongs only to this fixture. Copy the files for each
test. The source and the other destination objects are unnecessary because
the refusal occurs before a catalog or pack is fetched.
