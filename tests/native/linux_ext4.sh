#!/bin/bash
# Only for the guest that linux_guest.sh starts.
[[ $PPID == 1 && -f /metastore-test-guest ]] || exit 1
set -eux
insmod /brd.ko rd_nr=2 rd_size=65536
mkfs.ext4 -q -O project -F /dev/ram0
mount -t ext4 /dev/ram0 /work
cd /work
uname -r
mkdir parent
touch parent/item
chmod 640 parent/item
chown 101:102 parent/item
setfacl -m u:103:r-- parent/item
setfattr -n trusted.check -v present parent/item
setcap cap_net_bind_service=ep parent/item
chattr -p 42 parent
chattr +P parent
chattr +dj parent/item
metastore save parent
cat .metadata
test "$(stat -c %a .metadata)" = 600
chattr -P parent
chattr -p 17 parent
chattr -dj parent/item
setfattr -x trusted.check parent/item
setfacl -b parent/item
chown 0:0 parent/item
chmod 600 parent/item
chattr +i parent/item
metastore restore
metastore diff
test "$(stat -c %u:%g:%a parent/item)" = 101:102:640
getfacl -n parent/item | grep -q 'user:103:r--'
test "$(getfattr --only-values -n trusted.check parent/item)" = present
getcap parent/item | grep -q 'cap_net_bind_service=ep'
lsattr -pd parent | grep -Eq '^ *42 +[^ ]*P'
lsattr parent/item | grep -Eq '^[^ ]*d'
lsattr parent/item | grep -Eq '^[^ ]*j'
metastore restore
metastore diff
chattr +a parent/item
metastore save parent
chattr -a parent/item
chmod 600 parent/item
metastore restore
lsattr parent/item | grep -Eq '^[^ ]*a'
metastore diff
# A signature is kept, a plain hash is not. This one is not a real signature.
touch signed hashed
signature=0x030204010203040002abcd
setfattr -n security.ima -v $signature signed
setfattr -n security.ima -v "0x0404$(printf '%064d' 0)" hashed
printf '{"metastore":1}\n' >.metadata
metastore save signed hashed
grep '"signed"' .metadata | grep -q '"security.ima":'
if grep '"hashed"' .metadata | grep -q '"security.ima":'; then false; fi
setfattr -x security.ima signed
if metastore diff; then false; else test "$?" = 1; fi
metastore restore
metastore diff
getfattr -e hex -n security.ima signed | grep -q $signature
# Without one now, as after an edit, the recorded one is out of date.
setfattr -x security.ima signed
metastore save
if grep -q '"security.ima":' .metadata; then false; fi
metastore diff
echo 'IMA PASS'
printf '{"metastore":1}\n' >.metadata
# Pipes and devices have the same, and nothing may open them.
mkfifo pipe
mknod device c 1 3
for name in pipe device; do
    chmod 640 "$name"
    setfacl -m u:103:r-- "$name"
    setfattr -n trusted.check -v present "$name"
done
metastore save pipe device
for name in pipe device; do
    setfacl -b "$name"
    setfattr -x trusted.check "$name"
done
if metastore diff; then false; else test "$?" = 1; fi
metastore restore
metastore diff
for name in pipe device; do
    getfacl -n "$name" | grep -q 'user:103:r--'
    test "$(getfattr --only-values -n trusted.check "$name")" = present
done
printf '{"metastore":1}\n' >.metadata
mkdir base
cat > .metadata <<'SNAPSHOT'
{"metastore":1,"paths":["base"]}
{"path":"base","type":"dir","perms":"rwxr-s---","default":"rwxr-x---","group":102,"project":42,"flags":["project_inherit"]}
{"path":"base/child","type":"dir"}
SNAPSHOT
chattr +i base
metastore restore
test "$(stat -c %g:%a base)" = 102:2750
test "$(stat -c %g:%a base/child)" = 102:2700
getfacl -n base/child | grep -q 'default:group::r-x'
lsattr -pd base/child | grep -Eq '^ *42 +[^ ]*P'
metastore diff
cat > .metadata <<'SNAPSHOT'
{"metastore":1,"paths":["base"]}
{"path":"base","type":"dir","flags":["immutable"]}
{"path":"base/another","type":"dir"}
SNAPSHOT
chattr +i base
metastore restore
test -d base/another
lsattr -d base | grep -Eq '^[^ ]*i'
metastore diff
touch protected
chmod 600 protected
chattr +i protected
cat > .metadata <<'SNAPSHOT'
{"metastore":1}
{"path":"protected","type":"file","perms":"rw-r-----","flags":["immutable","nodump"]}
SNAPSHOT
metastore restore
lsattr protected | grep -Eq '^[^ ]*i'
test "$(stat -c %a protected)" = 640
metastore diff
# A value larger than ext4's inline capacity fails after temporary access.
printf '{"metastore":1}\n{"path":"protected","type":"file","xattrs":{"user.large":"%016384d"}}\n' 0 > .metadata
if metastore restore 2>/tmp/restore-error; then
    false
else
    test "$?" = 1
fi
grep -Eq 'No space left on device|os error 28' /tmp/restore-error
lsattr protected | grep -Eq '^[^ ]*i'
touch scoped
setcap -n 100000 cap_net_bind_service=ep scoped
printf '{"metastore":1}\n' >.metadata
metastore save scoped
grep -q '"root":100000' .metadata
setcap -r scoped
metastore restore
getcap -n scoped | grep -q 'rootid=100000'
metastore diff
# Removing a managed attribute and retaining a present empty one differ.
cat > .metadata <<'SNAPSHOT'
{"metastore":1,"paths":["scoped"]}
{"path":"scoped","type":"file","caps":{}}
SNAPSHOT
metastore restore
getfattr -n security.capability scoped | grep -q 'security.capability='
metastore diff
cat > .metadata <<'SNAPSHOT'
{"metastore":1,"fields":["caps"],"paths":["scoped"]}
{"path":"scoped","type":"file"}
SNAPSHOT
metastore restore
if getfattr -n security.capability scoped 2>/dev/null; then false; fi
metastore diff
# Without its project feature ext4 answers 0 and stores nothing. The kernel
# tells the two apart since 6.18.
mkdir plain
mkfs.ext4 -q -O ^project,^quota -F /dev/ram1
mount -t ext4 /dev/ram1 plain
touch plain/item
printf '%s\n' '{"metastore":1}' '{"path":"plain/item","type":"file","project":42}' >.metadata
IFS=.- read -r major minor _ <<<"$(uname -r)"
if ((major > 6 || major == 6 && minor >= 18)); then
    metastore restore
    metastore diff
    echo "PROJECT FEATURE PASS"
else
    rc=0
    metastore diff || rc=$?
    test "$rc" = 1
fi
# A recorded folder where another filesystem is mounted is cleaned up as well.
mkdir plain/gone
printf '%s\n' '{"metastore":1,"paths":["plain"]}' '{"path":"plain","type":"dir"}' >.metadata
metastore restore --prune
test ! -e plain/gone
test -e plain/item
echo "PRUNE PASS"
# This filesystem has no access lists. The mode has to stay too, as it would
# give the owning group what is only the limit of the list.
mkdir simple
mount -t ramfs none simple
touch simple/item
chmod 600 simple/item
list='[{"user":103,"allow":"r--"},{"limit":"r--"},"rw-------"]'
printf '%s\n' '{"metastore":1}' "{\"path\":\"simple/item\",\"type\":\"file\",\"perms\":$list}" >.metadata
if metastore restore 2>/tmp/restore-error; then
    false
else
    test "$?" = 1
fi
cat /tmp/restore-error
grep -q 'this filesystem has no access lists' /tmp/restore-error
test "$(stat -c %a simple/item)" = 600
echo "NO LISTS PASS"
# Tiny containers have no lists of accounts.
mkdir nothing
mount --bind nothing /etc
printf '{"metastore":1}\n' >.metadata
metastore save scoped
grep -q '"owner":0,"group":0' .metadata
metastore diff
echo "NO ACCOUNTS PASS"
