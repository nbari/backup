#!/usr/bin/env bash
set -euo pipefail
umask 077

[[ $# == 1 && $1 == /* ]] || { echo 'usage: build-drill-archive.sh /new/output' >&2; exit 2; }
output=$1
mkdir -- "$output"
cd -- "$(dirname -- "$0")/.."
target=x86_64-unknown-linux-musl
version=$(python3 -EsB -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
cargo build --offline --release --locked --target "$target"
binary="target/$target/release/backup"
[[ $("$binary" --version) == "backup $version" || $("$binary" --version) == "backup $version ("*")" ]]
directory="backup-$version-$target"
mkdir -- "$output/$directory" "$output/dist"
cp -- "$binary" "$output/$directory/backup"
strip -s "$output/$directory/backup"
chmod 0755 -- "$output/$directory" "$output/$directory/backup"
cd -- "$output"
tar -czf "dist/$directory.tar.gz" "$directory"
cd dist
sha256sum -- * > SHA256SUMS
printf 'Rehearsal of unreleased backup %s\n' "$version" >&2
printf '%s\n' "$directory.tar.gz"
