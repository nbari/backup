#!/usr/bin/env bash
# check-file-size.sh [--update]: keep the source files small.
#
# A file may have 500 lines of production code, a file of tests 800, and the
# tests at the end of a production file 200. What was longer before the rule is
# in scripts/file-size-baseline.txt with its length: it may shrink and not grow.
# --update writes shorter lengths there, and never adds or raises one.
set -euo pipefail
cd "${BACKUP_SIZE_ROOT:-$(dirname "$0")/..}"
baseline=scripts/file-size-baseline.txt
update=${1:-}
[[ -z $update || $update == --update ]] || { echo "usage: $0 [--update]" >&2; exit 2; }
[[ -f $baseline ]] || : > "$baseline"

measure() {
    local at dirs=()
    for at in src tests fuzz; do [[ ! -d $at ]] || dirs+=("$at"); done
    find "${dirs[@]}" -name '*.rs' -not -path '*/target/*' -print0 | sort -z |
        xargs -0 awk '
            function done_with() {
                if (file == "") return
                if (file ~ /(^|\/)tests?([_\/.]|$)|_tests?(\.rs|\/)|testing\.rs$/) { print "tests", 800, total, file; return }
                print "code", 500, total - inline, file
                if (inline) print "inline-tests", 200, inline, file
            }
            FNR == 1 { done_with(); file = FILENAME; total = 0; inline = 0; inside = 0 }
            { total++ }
            /^(pub(\([a-z]+\))? )?mod [a-z_]*tests? \{$/ { inside = 1 }
            inside { inline++ }
            inside && /^}$/ { inside = 0 }
            END { done_with() }'
}

measure | awk -v baseline="$baseline" -v update="$update" '
    BEGIN { while ((getline line < baseline) > 0) { split(line, at, " "); was[at[1] " " at[3]] = at[2] } }
    {
        key = $1 " " $4; length_now = $3
        if (length_now <= $2) next
        if (!(key in was)) { print $4 ": " length_now " lines of " $1 ", the limit is " $2 ": split it by responsibility"; bad = 1; next }
        if (length_now > was[key]) { print $4 ": " length_now " lines of " $1 ", it had " was[key] ": move something out, do not add to it"; bad = 1; kept[key] = was[key]; next }
        if (length_now < was[key]) shorter++
        kept[key] = length_now
    }
    END {
        n = 0; for (key in was) if (!(key in kept)) gone++
        if (!bad && update != "") { printf "" > baseline; for (key in kept) { split(key, at, " "); print at[1], kept[key], at[2] | ("sort > " baseline) } }
        else if (!bad && shorter + gone) { print shorter + gone " file(s) got shorter: run scripts/check-file-size.sh --update"; bad = 1 }
        for (key in kept) n++
        if (!bad) print "File sizes are right; " n " older one(s) still to be split."
        exit bad
    }'
