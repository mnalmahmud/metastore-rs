#!/bin/sh
# Check a tag such as v1.2.3 before a release: it must be the version in Cargo.toml,
# and not too small for the commits since the last tag. HEAD is what gets released.
set -eu
new=${1#v}
grep -qx "version = \"$new\"" Cargo.toml || { echo "$1 is not the version in Cargo.toml" >&2; exit 1; }
old=$(git -c versionsort.suffix=- tag --list 'v*' --sort=-v:refname | grep -vxF "$1" | head -n 1)
commits=$(git log --format=%B "$old..HEAD")
old=${old#v}
# With ~, sort puts 1.0.0-rc.1 before 1.0.0.
newest=$(printf '%s\n' "$old" "$new" | tr - '~' | sort -V | tail -n 1 | tr '~' -)
[ "$newest" = "$new" ] || { echo "$new is older than $old" >&2; exit 1; }
has() { printf '%s\n' "$commits" | grep -E "$1" >/dev/null; }
too_small() { echo "$new is too small after $old: there is $1" >&2; exit 1; }
if has '^[a-z]+(\([a-z0-9-]+\))?!: |^BREAKING[ -]CHANGE: '; then
    # Before 1.0, a new minor version may break something.
    if [ "${new%%.*}" = 0 ]; then
        [ "${new%.*}" != "${old%.*}" ] || too_small "a breaking change"
    else
        [ "${new%%.*}" != "${old%%.*}" ] || too_small "a breaking change"
    fi
elif has '^feat(\([a-z0-9-]+\))?: '; then
    [ "${new%.*}" != "${old%.*}" ] || too_small "something new"
fi
