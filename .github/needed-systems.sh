#!/bin/bash
# Print which systems must test the changes since the commit $1, such as main.
# Leave out only what a system never compiles or runs. A file that nobody thought
# of is then tested everywhere.
set -eu
untested=(':!*.md' ':!.github/ISSUE_TEMPLATE' ':!.github/aur' ':!.github/hooks'
    ':!.github/check-guides.sh' ':!.github/check-version.sh' ':!.github/licenses.py'
    ':!.github/musl-COPYRIGHT' ':!.github/renovate.json5' ':!.github/workflows/publish.yml'
    ':!.github/workflows/release.yml' ':!install.ps1' ':!install.sh')
linux=(':!src/linux*' ':!tests/limits.rs' ':!tests/linux.rs' ':!tests/native/linux_*')
bsd=(':!src/bsd*' ':!tests/native/freebsd*')
windows=(':!src/windows*' ':!tests/native/windows*' ':!tests/windows.rs')
unix=(':!src/unix*' ':!tests/commands.rs' ':!tests/common' ':!tests/data' ':!tests/git.rs'
    ':!tests/hooks.rs' ':!tests/library.rs' ':!tests/signals.rs' ':!tests/native/root.sh')
base=$1
look() {
    needed=true # also if git fails
    if git diff --quiet "$base" HEAD -- . "${untested[@]}" "${@:2}"; then needed=false; fi
    echo "$1=$needed"
}
look linux "${bsd[@]}" "${windows[@]}"
look macos "${linux[@]}" "${windows[@]}" # it shares src/bsd
look bsd "${linux[@]}" "${windows[@]}"
look windows "${linux[@]}" "${bsd[@]}" "${unix[@]}"
