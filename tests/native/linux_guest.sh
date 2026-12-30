#!/bin/bash
# Boot an offline x86-64 Linux guest without a disk to run privileged checks.
# Run as an ordinary user. The guest formats only its own RAM disks. KERNEL
# must have built-in ext4, devtmpfs and serial console support.
set -euo pipefail
if (($# < 3)); then
    echo "usage: $0 BINARY RELEASE ext4|filesystems|smack|selinux [KERNEL]" >&2
    exit 2
fi
binary=$1 release=$2 check=$3 kernel=${4:-/boot/vmlinuz-$2}
here=$(cd "$(dirname "$0")" && pwd)
commands="bash mount insmod mkfs.ext4 uname mkdir touch chmod chown setfacl getfacl
    setfattr getfattr setcap getcap chattr lsattr cat stat grep"
script=linux_labels.sh memory=768 options='' modules=''
case $check in
    ext4) script=linux_ext4.sh commands+=" mkfifo mknod" ;;
    filesystems)
        script=linux_filesystems.sh memory=1536 modules="btrfs xfs f2fs nfsd nfsv4"
        commands+=" dmesg mkfs.btrfs mkfs.xfs mkfs.f2fs ip rpc.mountd rpc.nfsd
            exportfs mount.nfs umount ln rm" ;;
    smack) commands+=" cmp ln mkfifo mknod tr" options="security=smack lsm=landlock,yama,smack,bpf" ;;
    selinux)
        commands+=" cmp chroot dd ln mkfifo mknod tr"
        options="security=selinux selinux=1 enforcing=0 lsm=landlock,yama,selinux,bpf" ;;
    *) echo "unknown check $check" >&2; exit 2 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=$tmp/root
mkdir -p "$root"/{bin,dev,sys,proc,work,etc,tmp,lib64}
touch "$root/metastore-test-guest"
echo 'root:x:0:0:root:/:/bin/bash' >"$root/etc/passwd"
echo 'root:x:0:' >"$root/etc/group"
cp "$here/$script" "$root/check"
cat >"$root/init" <<'INIT'
#!/bin/bash
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
if bash /check; then echo 'METASTORE GUEST PASS'; fi
echo o >/proc/sysrq-trigger
# The kernel panics if this ends before the power is off.
while :; do :; done
INIT
chmod 755 "$root/init"
if [[ $check == selinux ]]; then
    # Fedora's own policy, ready to load.
    podman run --rm registry.fedoraproject.org/fedora:45 sh -c '
        dnf -y -q --setopt=install_weak_deps=False --setopt=tsflags=noscripts \
            install selinux-policy-targeted >&2 && cat /etc/selinux/targeted/policy/policy.*
    ' >"$root/test.policy"
fi

unpack() {
    case $1 in
        *.zst) zstd -dc "$1" ;;
        *.xz) xz -dc "$1" ;;
        *.gz) gzip -dc "$1" ;;
        *) cat "$1" ;;
    esac
}
# Print the files to load for a module, dependencies first.
files() {
    modprobe -S "$release" --show-depends "$1" | sed -n 's/^insmod \([^ ]*\).*/\1/p'
}
unpack "$(files brd)" >"$root/brd.ko"
number=100
for file in $(for module in $modules; do files "$module"; done | awk '!seen[$0]++'); do
    unpack "$file" >"$root/$number.ko"
    number=$((number + 1))
done
if [[ $modules ]]; then
    for name in netconfig protocols services; do
        if [[ -e /etc/$name ]]; then cp "/etc/$name" "$root/etc"; fi
    done
fi
add() {
    cp -L "$2" "$root/bin/$1"
    # A static program has no libraries to list.
    for lib in $(ldd "$2" 2>/dev/null | grep -o '/[^ ]* (' | tr -d ' ('); do
        cp -L "$lib" "$root/lib64"
    done
}
for command in $commands; do
    path=$(command -v "$command") || { echo "missing $command" >&2; exit 1; }
    if [[ $path != /* ]]; then path=$(type -P "$command"); fi
    add "$command" "$path"
done
add metastore "$binary"
(cd "$root" && find . -mindepth 1 | cpio --quiet -o -H newc --owner=0:0) >"$tmp/initrd"

# The kernel passes unknown assignments to init as its environment.
timeout 240 qemu-system-x86_64 -accel kvm -accel tcg -cpu max -m "$memory" \
    -no-reboot -nodefaults -display none -serial stdio -nic none \
    -kernel "$kernel" -initrd "$tmp/initrd" \
    -append "console=ttyS0 quiet panic=-1 rdinit=/init LD_LIBRARY_PATH=/lib64 $options" \
    </dev/null | tr -d '\r' | tee "$tmp/log"
grep -qx 'METASTORE GUEST PASS' "$tmp/log"
if grep -q 'Kernel panic' "$tmp/log"; then exit 1; fi
