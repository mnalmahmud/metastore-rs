#!/bin/sh
# Write PKGBUILD and .SRCINFO of the AUR package $1 for version $2 into the folder
# $3, which already has what the package downloads. With `build` as $4, also
# build, test and install it.
set -eu
case $2 in *-*) echo "AUR allows no version such as $2"; exit ;; esac
folder=$(cd "$3" && pwd)
sed "s/@VERSION@/$2/g" "$(dirname "$0")/$1/PKGBUILD" >"$folder/PKGBUILD"
for file in "$folder"/metastore-rs-*; do
    sum=$(sha256sum <"$file" | cut -d ' ' -f 1)
    sed "s/@${file##*/}@/$sum/" "$folder/PKGBUILD" >"$folder/new"
    mv "$folder/new" "$folder/PKGBUILD"
done
if grep '@metastore' "$folder/PKGBUILD"; then echo "a download is missing" >&2; exit 1; fi

# Not pinned, because Arch only supports its newest state. It sees no secrets and
# cannot change what gets published, only print .SRCINFO.
# makepkg refuses to run as root.
docker run --rm -v "$folder:/package:ro" archlinux:base-devel sh -euc '
    useradd -m builder
    cp -R /package /home/builder/package
    chown -R builder /home/builder/package
    cd /home/builder/package
    runuser -u builder -- makepkg --printsrcinfo
    exec >&2
    if [ "$1" = build ]; then
        . ./PKGBUILD
        pacman -Syu --noconfirm --needed "${depends[@]}" "${makedepends[@]}" "${checkdepends[@]}"
        runuser -u builder -- makepkg
        pacman -U --noconfirm "$pkgname-$pkgver"-*.pkg.tar.zst
        metastore --version
    fi
' sh "${4:-}" >"$folder/.SRCINFO"
