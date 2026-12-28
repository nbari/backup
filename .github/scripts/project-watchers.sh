#!/usr/bin/env bash
# project-watchers.sh ROOT: print the process ids of each cargo-watch that may
# build or change the project at ROOT. One is left out only when it is plainly of
# another project: started neither in ROOT nor in a parent of it, without the
# name of ROOT's directory anywhere in its arguments, and with no argument that
# leads there by a link.
# One that cannot be told is printed.
set -euo pipefail
root=$(cd "$1" && pwd -P)

directory_of() {
    if [[ -d /proc/self/cwd ]]; then
        readlink "/proc/$1/cwd"
    else
        # lsof doubles each backslash of a name.
        lsof -a -d cwd -p "$1" -Fn | sed -n 's/^n//p' | sed 's/\\\\/\\/g'
    fi
}

# Whether the directory $1 is ROOT, in it, or a parent of it.
concerns() {
    [[ "$1/" == "$root"/* || "$root/" == "${1%/}"/* ]]
}

# Whether a word of the arguments $2, seen from the directory $1, leads to ROOT.
leads_there() (
    set -f
    cd "$1" 2>/dev/null || exit 0
    for word in $2; do
        # A plain word that is no link is only a word of the command.
        [[ "$word" == */* || "$word" == . || "$word" == .. || -L "$word" ]] || continue
        place=$(realpath -- "$word" 2>/dev/null) || continue
        if concerns "$place"; then exit 0; fi
    done
    exit 1
)

# The name of the program itself: macOS gives argv[0] for comm.
ps -axo pid=,ucomm= | while read -r pid command; do
    # `cargo watch` becomes this program; a text that names it is not one.
    [[ "${command##*/}" == cargo-watch ]] || continue
    directory=$(directory_of "$pid" 2>/dev/null) || directory=
    arguments=$(ps -ww -o args= -p "$pid" 2>/dev/null) || arguments=
    # Gone since it was listed.
    [[ -n "$directory$arguments" ]] || ps -p "$pid" >/dev/null 2>&1 || continue
    # A directory that is not known may be told as a message (lsof on macOS).
    if [[ "$directory" != /* || "$directory" == *"info error"* || -z "$arguments" ||
        "$arguments" == *"${root##*/}"* ]] ||
        concerns "$directory" || leads_there "$directory" "$arguments"; then
        printf '%s\n' "$pid"
    fi
done
