#!/bin/bash
[[ $PPID == 1 && -f /metastore-test-guest ]] || exit 1
set -eux
mount -t securityfs securityfs /sys/kernel/security && cat /sys/kernel/security/lsm || true
grep -E "selinuxfs|smackfs" /proc/filesystems || true
insmod /brd.ko rd_nr=4 rd_size=524288
for module in /[0-9]*.ko; do insmod "$module"; done
mkdir /run /var /mnt /srv /sbin
ln -s /bin/mount.nfs /sbin/mount.nfs
mkdir -p /var/lib/nfs/{v4recovery,nfsdcltrack} /var/run
echo '127.0.0.1 localhost' >/etc/hosts
ip link set lo up
mkfs.ext4 -q -F /dev/ram0
mount -t ext4 /dev/ram0 /srv
mount -t nfsd nfsd /proc/fs/nfsd
echo '/srv 127.0.0.1(rw,sync,fsid=0,no_subtree_check,no_root_squash)' >/etc/exports
exportfs -ra
rpc.mountd -N 2 -N 3
echo 10 >/proc/fs/nfsd/nfsv4gracetime
rpc.nfsd -N 3 2
mount.nfs 127.0.0.1:/ /mnt -o vers=4.1,proto=tcp,port=2049,retry=0
cd /mnt
touch item
chmod 1640 item
metastore save item
cat .metadata
grep -q '"who":"owner"' .metadata
# The client may show an old mode here, so ask the server.
for mode in 600 666; do
    chmod "$mode" item
    metastore restore
    metastore diff
    test "$(stat -c %a /srv/item)" = 1640
done
# A named grant on the snapshot itself stays, unless it would show others what
# is private.
printf '%s\n' '{"metastore":1,"fields":["perms"],"paths":["item"]}' >.metadata
chmod 640 .metadata
setfacl -m u:103:r-- /srv/.metadata
echo 3 >/proc/sys/vm/drop_caches
metastore save
grep -q '"path":"item"' .metadata
getfacl -n /srv/.metadata | grep -q '^user:103:r--'
printf '%s\n' '{"metastore":1,"paths":["item"]}' \
    '{"path":"item","type":"file","xattrs":{"mac.biba":"high"}}' >.metadata
metastore save
grep -q '"mac.biba":"high"' .metadata
if getfacl -n /srv/.metadata | grep '^user:103'; then exit 1; fi
echo "NFS PASS"
cd /
for fs in btrfs xfs f2fs; do
    case "$fs" in
        btrfs) disk=/dev/ram1; mkfs.btrfs -q -f "$disk"; flag=C ;;
        xfs) disk=/dev/ram2; mkfs.xfs -f "$disk"; flag=x ;;
        f2fs) disk=/dev/ram3; mkfs.f2fs -f -C utf8 "$disk"; flag=F ;;
    esac
    mount -t "$fs" "$disk" /work || { dmesg; false; }
    cd /work
    if [[ "$flag" == F ]]; then mkdir item; else touch item; fi
    chattr "+$flag" item || { dmesg; false; }
    metastore save item
    cat .metadata
    chattr "-$flag" item
    metastore restore
    metastore diff
    lsattr -d item | grep -Eq "^[^ ]*$flag"
    if [[ "$flag" == C ]]; then
        # Btrfs refuses this one once there is data. The other flag still comes.
        echo data >full
        printf '%s\n' '{"metastore":1}' \
            '{"path":"full","type":"file","flags":["nocow","nodump"]}' >.metadata
        rc=0
        metastore restore 2>/tmp/refused || rc=$?
        [[ $rc == 1 ]]
        grep -q 'nocow not changed' /tmp/refused
        lsattr full | grep -Eq '^[^ ]*d'
    fi
    if [[ "$flag" == F ]]; then
        touch item/A
        [[ -f item/a ]]
        chmod 644 item/A
        printf '%s\n' '{"metastore":1}' \
            '{"path":"item/A","type":"file","perms":"rw-------"}' \
            '{"path":"item/a","type":"file","perms":"rw-r-----"}' >.metadata
        original=$(cat .metadata)
        for action in restore save; do
            rc=0
            metastore "$action" || rc=$?
            [[ $rc == 1 && $(stat -c%a item/A) == 644 && $(cat .metadata) == "$original" ]]
        done
        mkdir item/Empty
        printf '%s\n' '{"metastore":1}' \
            '{"path":"item","type":"dir"}' \
            '{"path":"item/a","type":"file","perms":"rw-r-----"}' \
            '{"path":"item/empty","type":"dir"}' >.metadata
        metastore restore --prune
        [[ -d item/Empty && $(stat -c%a item/A) == 640 ]]
        metastore save
        grep -q '"path":"item/a"' .metadata
        grep -q '"path":"item/empty"' .metadata
        metastore diff
        # An unborn worktree with an empty index selects empty directories.
        mkdir -p .git/objects .git/refs/heads
        echo 'ref: refs/heads/main' >.git/HEAD
        mkdir $'item/\xc3\xa9'
        [[ -d $'item/e\xcc\x81' ]]
        for stored in empty 'e\u0301'; do
            live=item/Empty
            if [[ "$stored" != empty ]]; then live=$'item/\xc3\xa9'; fi
            chmod 755 "$live"
            printf '%s\n' '{"metastore":1,"git":true}' '{"path":"item","type":"dir"}' >.metadata
            printf '{"path":"item/%s","type":"dir","perms":"rwx------"}\n' "$stored" >>.metadata
            rc=0
            metastore diff || rc=$?
            [[ $rc == 1 ]]
            metastore restore
            [[ $(stat -c%a "$live") == 700 ]]
            metastore diff
        done
        chmod 755 item/Empty
        printf '%s\n' '{"metastore":1,"git":true}' '{"path":"item","type":"dir"}' \
            '{"path":"item/Empty","type":"dir","perms":"rwx------"}' \
            '{"path":"item/empty","type":"dir","perms":"rwxr-x---"}' >.metadata
        rc=0
        metastore restore || rc=$?
        [[ $rc == 1 && $(stat -c%a item/Empty) == 755 ]]
        echo 'casefold PASS'
    fi
    echo "$fs PASS"
    cd /
    umount /work
done
