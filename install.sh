#!/bin/sh
# Downloads the newest metastore-rs for this system and installs or upgrades it.
# PREFIX is where to install, METASTORE_URL where to download from.
set -eu
umask 022

die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

get() { # file name; into the folder $work
    if command -v curl >/dev/null; then curl -fsSL --proto-redir =https -o "$work/$1" "$url/$1"
    elif command -v wget >/dev/null; then wget -qO "$work/$1" "$url/$1"
    elif command -v fetch >/dev/null; then fetch -qo "$work/$1" "$url/$1"
    elif [ "$(uname -s)" = OpenBSD ]; then ftp -Vo "$work/$1" "$url/$1"
    else die "this needs curl or wget"
    fi || die "can't download $url/$1"
}

checksum() {
    if command -v sha256sum >/dev/null; then sha256sum <"$1"
    elif command -v sha256 >/dev/null; then sha256 -q <"$1"
    else shasum -a 256 <"$1"
    fi | cut -d ' ' -f 1
}

# A function, so that half a download does nothing.
main() {
    url=${METASTORE_URL:-https://github.com/mnalmahmud/metastore-rs/releases/latest/download}
    prefix=${PREFIX:-/usr/local}
    target=${prefix%/}/bin/metastore
    system="$(uname -s) $(uname -m)"
    case $system in
        Linux\ x86_64) name=linux-x86_64 ;;
        Linux\ aarch64) name=linux-aarch64 ;;
        Darwin\ arm64) name=macos-aarch64 ;;
        FreeBSD\ amd64) name=freebsd$(uname -r | cut -d . -f 1)-x86_64 ;;
        OpenBSD\ amd64) name=openbsd$(uname -r)-x86_64 ;;
        DragonFly\ x86_64) name=dragonfly$(uname -r | cut -d - -f 1)-x86_64 ;;
        *) die "there is no download for $system. Build it from source instead." ;;
    esac
    name=metastore-rs-$name

    # Not by starting it: after an upgrade of OpenBSD, our old one can't start.
    if [ -e "$target" ] && ! grep -q metastore-rs "$target"; then
        die "$target is another program. Remove it first, or set PREFIX."
    fi
    existing=${prefix%/}/bin
    while [ ! -e "$existing" ]; do existing=$(dirname "$existing"); done
    if [ -w "$existing" ]; then as_root=
    elif command -v sudo >/dev/null; then as_root=sudo
    elif command -v doas >/dev/null; then as_root=doas
    else die "can't write to $existing. Run this as root, or set PREFIX."
    fi

    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM # dash skips the line above for these
    echo "Downloading $name"
    get SHA256SUMS
    get "$name.tar.gz"
    expected=$(awk -v name="$name.tar.gz" '$2 == name { print $1 }' "$work/SHA256SUMS")
    [ -n "$expected" ] && [ "$(checksum "$work/$name.tar.gz")" = "$expected" ] ||
        die "the download is damaged. Nothing was changed."
    tar -xzf "$work/$name.tar.gz" -C "$work"

    # The old one stays until the new one has started.
    $as_root mkdir -p "${prefix%/}/bin"
    $as_root install -m 755 "$work/$name/metastore" "$target.new"
    version=$("$target.new" --version) || {
        $as_root rm -f "$target.new"
        die "the program does not start on this system. Nothing was changed."
    }
    $as_root mv -f "$target.new" "$target"
    echo "Installed $version as $target"
    found=$(command -v metastore) || found=
    [ "$found" = "$target" ] ||
        echo "But your shell finds ${found:-no metastore}. Put ${prefix%/}/bin first in your PATH."
}
main
