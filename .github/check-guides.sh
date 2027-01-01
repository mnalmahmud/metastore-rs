#!/bin/sh
# Check that the links between our guides lead somewhere, and that the sections
# which AGENTS.md names in bold, or a file as "Name" in DEVELOPMENT.md, exist.
set -eu
cd "$(dirname "$0")/.."
web=https://github.com/mnalmahmud/metastore-rs/blob/main/
failed=0
fail() { echo "$1" >&2; failed=1; }
headings() { awk '/^ *```/ { code = !code } !code && sub(/^#+ /, "")' "$1"; }
# GitHub's name for a heading in a link.
anchors() { headings "$1" | tr '[:upper:] ' '[:lower:]-' | tr -cd '[:alnum:]_\n-'; }

# Lines of FILE:LINK. The guides link with ](LINK), other files only with $web.
links=$(git ls-files '*.md' | while read -r file; do
        grep -oE '\]\([^)]+\)' "$file" | sed "s|^](|$file:|; s|)\$||" || true
    done
    git grep -oE "${web}[^)\"' ]+" -- ':!*.md')
while IFS= read -r line; do
    file=${line%%:*} link=${line#*:}
    case $link in
    "$web"*) target=${link#"$web"} ;;
    *://* | mailto:*) continue ;;
    '#'*) target=$file$link ;;
    *) target=$(dirname "$file")/$link ;;
    esac
    path=${target%%#*}
    if [ ! -e "$path" ]; then
        fail "$file: $link: no such file"
    elif [ "$path" != "$target" ] && ! anchors "$path" | grep -qxF -- "${target#*#}"; then
        fail "$file: $link: no such section"
    fi
done <<EOF
$links
EOF

names=$(grep -oE '\*\*[^*]+\*\*' AGENTS.md | tr -d '*'
    git grep -hoE '"[^"]+" in DEVELOPMENT\.md' -- ':!.github/check-guides.sh' | cut -d '"' -f 2)
while IFS= read -r name; do
    headings DEVELOPMENT.md | grep -qxF -- "$name" || fail "DEVELOPMENT.md has no section \"$name\""
done <<EOF
$names
EOF
exit "$failed"
