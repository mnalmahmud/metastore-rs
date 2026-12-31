#!/bin/bash
# Only for the guest that linux_guest.sh starts.
[[ $PPID == 1 && -f /metastore-test-guest ]] || exit 1
set -eux
mount -t tmpfs tmpfs /tmp
mount -t securityfs securityfs /sys/kernel/security
cat /sys/kernel/security/lsm
uname -r
if [[ -f /test.policy ]]; then
    grep -qw selinux /sys/kernel/security/lsm
    mkdir -p /sys/fs/selinux
    mount -t selinuxfs selinuxfs /sys/fs/selinux
    dd if=/test.policy of=/sys/fs/selinux/load bs=64M # the kernel wants a single write
    # Only labelled programs may run.
    setfattr -n security.selinux -v system_u:object_r:bin_t:s0 /bin/*
    setfattr -n security.selinux -v system_u:object_r:lib_t:s0 /lib64/*
    # Go on as somebody who logged in as root, with a console that has a label.
    # Not with echo, whose line break of its own would undo it.
    printf %s unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 >/proc/self/attr/current
    exec </dev/console >/dev/console 2>&1
    echo 1 >/sys/fs/selinux/enforce
    test "$(cat /sys/fs/selinux/enforce)" = 1
    grep -q unconfined_t /proc/self/attr/current
else
    grep -qw smack /sys/kernel/security/lsm
fi
insmod /brd.ko rd_nr=1 rd_size=65536
mkfs.ext4 -q -F /dev/ram0
mount -t ext4 /dev/ram0 /work
cd /work
touch item
check_label() {
    local key=$1 initial=$2 changed=$3
    echo '{"metastore":1}' >.metadata # the next save chooses what to record
    setfattr -n "$key" -v "$initial" item
    getfattr -n "$key" --only-values item >/tmp/initial
    metastore save item
    cat .metadata
    grep -q "\"$key\":" .metadata
    setfattr -n "$key" -v "$changed" item
    getfattr -n "$key" --only-values item >/tmp/changed
    if cmp -s /tmp/initial /tmp/changed; then exit 1; fi
    if metastore diff; then exit 1; else test "$?" = 1; fi
    metastore restore
    metastore diff
    metastore restore
    getfattr -n "$key" --only-values item >/tmp/restored
    cmp /tmp/initial /tmp/restored
    echo "$key PASS"
}
# A link has a label of its own. Nothing may open the pipe, which would wait.
check_special() {
    local key=$1 initial=$2 changed=$3 name
    ln -s item link
    mkfifo pipe
    mknod device c 1 3
    getfattr -n "$key" --only-values item >/tmp/target
    setfattr -h -n "$key" -v "$initial" link pipe device
    metastore save link pipe device
    setfattr -h -n "$key" -v "$changed" link pipe device
    if metastore diff; then exit 1; else test "$?" = 1; fi
    metastore restore
    metastore diff
    for name in link pipe device; do
        test "$(getfattr -h -n "$key" --only-values "$name" | tr -d '\0')" = "$initial"
    done
    getfattr -n "$key" --only-values item | cmp - /tmp/target
    echo 'special files PASS'
}
if [[ -f /test.policy ]]; then
    check_label security.selinux system_u:object_r:etc_t:s0 system_u:object_r:user_home_t:s0
    check_special security.selinux system_u:object_r:etc_t:s0 system_u:object_r:user_home_t:s0
    # A type that this policy lacks stops only itself. Root could set one.
    chown 103:103 item .metadata
    chmod 600 item
    cat >.metadata <<'EOF'
{"metastore":1,"paths":["item"]}
{"path":"item","type":"file","perms":"rw-r-----","xattrs":{"security.selinux":"system_u:object_r:no_such_t:s0"}}
EOF
    if chroot --userspec=103:103 --groups=103 / /bin/bash -c 'cd /work && metastore restore' 2>/tmp/denial; then
        exit 1
    fi
    cat /tmp/denial
    grep -q 'item: xattrs: ' /tmp/denial
    test "$(stat -c %a item)" = 640
    getfattr -n security.selinux --only-values item >/tmp/kept
    cmp /tmp/initial /tmp/kept
else
    check_label security.SMACK64 first second
    check_special security.SMACK64 first second
    # Without the label in the snapshot, it has to go again, also from these.
    printf '%s\n' '{"metastore":1,"fields":["xattrs.security.SMACK64EXEC"]}' >.metadata
    metastore save link pipe device
    setfattr -h -n security.SMACK64EXEC -v late link pipe device
    if metastore diff; then exit 1; else test "$?" = 1; fi
    metastore restore
    metastore diff
    for name in link pipe device; do
        if getfattr -h -n security.SMACK64EXEC "$name"; then exit 1; fi
    done
    echo 'removed special labels PASS'
    check_label security.SMACK64EXEC exec1 exec2
    check_label security.SMACK64MMAP map1 map2
    mkdir parent
    echo '{"metastore":1,"fields":["xattrs.security.SMACK64","xattrs.security.SMACK64TRANSMUTE"],"paths":["parent"]}' >.metadata
    metastore save
    setfattr -n security.SMACK64TRANSMUTE -v TRUE parent
    metastore restore
    metastore diff
    setfattr -n security.SMACK64TRANSMUTE -v TRUE parent
    metastore save parent
    grep -q '"security.SMACK64TRANSMUTE":"TRUE"' .metadata
    setfattr -x security.SMACK64TRANSMUTE parent
    metastore restore
    metastore diff
    getfattr -n security.SMACK64TRANSMUTE --only-values parent | grep -qFx TRUE
    # The new directory has no explicit label. It must inherit the
    # restored parent label during creation, before finalization.
    mkdir -p /sys/fs/smackfs
    mount -t smackfs smackfs /sys/fs/smackfs
    printf '_ fixture rwxt' >/sys/fs/smackfs/load2
    cat >.metadata <<'EOF'
{"metastore":1,"paths":["parent"]}
{"path":"parent","type":"dir","xattrs":{"security.SMACK64":"fixture","security.SMACK64TRANSMUTE":"TRUE"}}
{"path":"parent/new","type":"dir"}
EOF
    setfattr -x security.SMACK64TRANSMUTE parent
    metastore restore
    getfattr -n security.SMACK64 --only-values parent/new | grep -qFx fixture
    metastore diff
    echo 'security.SMACK64TRANSMUTE PASS'
fi
