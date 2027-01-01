#!/bin/sh
# Check UFS and ZFS as root with the program named in $1. Only for a machine
# that is thrown away afterwards. Create /.metastore-test-guest to confirm.
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] && [ -f /.metastore-test-guest ] || exit 1
set -ex
install -m 755 "$1" /metastore
umask 022
mkdir /tmp/work
disk=$(mdconfig -a -t swap -s 64m)
case "$disk" in md[0-9]*) ;; *) exit 1 ;; esac
newfs -U "/dev/$disk"
mount -o acls "/dev/$disk" /tmp/work
cd /tmp/work
mkdir /tmp/private
touch /tmp/private/item
chown 103:103 /tmp/private /tmp/private/item
chmod 000 /tmp/private/item
chroot -u 103 -g 103 / /bin/sh -c 'cd /tmp/private && /metastore save item && /metastore diff && /metastore restore'
test "$(stat -f %Lp /tmp/private/item)" = 0
mkdir published
(
    cd published
    touch target
    ln -s target link
    umask 027
    /metastore save link
    test "$(stat -f %Lp .metadata)" = 640
    setfacl -m u:103:r-- .metadata
    chmod -h 700 link
    /metastore save link
    getfacl -n .metadata | grep -q 'user:103:r--'
    setfacl -b .metadata
    chmod 600 .metadata
    chmod -h 755 link
    /metastore save link
    test "$(stat -f %Lp .metadata)" = 600
)
(
    mkdir retained
    cd retained
    touch item
    chmod 600 item
    chflags uchg item
    printf '%s\n' '{"metastore":1,"paths":["item"]}' '{"path":"item","type":"file","perms":"rw-r-----"}' >.metadata
    /metastore restore
    test "$(stat -f %Lp item)" = 640
    stat -f %Sf item | grep -q uchg
    chflags nouchg item
)
mkdir parent
touch parent/item
ln -s item parent/link
chmod -h 621 parent/link
chown 101:102 parent/item
chmod 640 parent/item
setfacl -m u:103:r-- parent/item
setfacl -d -m u::rwx,g::r-x,o::--- parent
setextattr user note hello parent/item
# Only root can see this one, so the snapshot has to be private.
setextattr system note hidden parent/item
chflags nodump parent/item
/metastore save parent
cat .metadata
grep -q '"system.note":"hidden"' .metadata
for _ in 1 2 3 4 5 6 7 8 9 10; do
    setfacl -m u:103:r-- .metadata
    /metastore save parent
    test "$(stat -f %Lp .metadata)" = 600
    if getfacl -n .metadata | grep -q 'user:103:'; then exit 1; fi
done
chflags dump parent/item
chmod -h 777 parent/link
rmextattr user note parent/item
rmextattr system note parent/item
setfacl -b parent/item
setfacl -k parent
chown 0:0 parent/item
chmod 600 parent/item
if /metastore diff; then exit 1; else test "$?" = 1; fi
/metastore restore
/metastore diff
test "$(stat -f '%u:%g:%Lp' parent/item)" = 101:102:640
getfacl -n parent/item | grep -q 'user:103:r--'
getfacl -d parent | grep -q 'group::r-x'
getextattr -q user note parent/item | grep -q hello
getextattr -q system note parent/item | grep -q hidden
stat -f %Sf parent/item | grep -q nodump
test -L parent/link
test "$(stat -f %Lp parent/link)" = 621
/metastore save parent
/metastore restore
/metastore diff
# This mount cannot hold such a label, which is no failure.
printf '%s\n' '{"metastore":1}' \
    '{"path":"parent/item","type":"file","perms":"rw-------","xattrs":{"mac.biba":"high"}}' >.metadata
/metastore restore
test "$(stat -f %Lp parent/item)" = 600
mkdir /tmp/ordered
other=$(mdconfig -a -t swap -s 64m)
case "$other" in md[0-9]*) ;; *) exit 1 ;; esac
newfs -U "/dev/$other"
mount -o nfsv4acls "/dev/$other" /tmp/ordered
cd /tmp/ordered
mkdir ordinary
(
    cd ordinary
    ln -s first link
    /metastore save link
    setfacl -a 0 'user:103:r::allow' .metadata
    chmod -h 641 link
    /metastore save link
    getfacl -n .metadata | grep -q 'user:103:r'
    /metastore diff
)
touch ordered
chmod 600 ordered
setfacl -a 0 'user:103:r::allow' ordered
getfacl -n ordered
/metastore save ordered
cat .metadata
grep -q '"who":"owner"' .metadata
/metastore diff
setfacl -b ordered
/metastore restore
getfacl -n ordered | grep -q 'user:103:r'
/metastore diff
/metastore restore
mkdir inheritable
setfacl -a 0 'user:103:r:fd:allow' inheritable
/metastore save inheritable
setfacl -b inheritable
/metastore restore
/metastore diff
touch inheritable/child
getfacl -n inheritable/child | grep -q 'user:103:r'
cd /tmp
kldload -n zfs
pooldisk=$(mdconfig -a -t swap -s 256m)
case "$pooldisk" in md[0-9]*) ;; *) exit 1 ;; esac
zpool create -o cachefile=none -O acltype=nfsv4 -O aclinherit=passthrough -m /tmp/pool metatest "/dev/$pooldisk"
cd /tmp/pool
mkdir tree
touch tree/item
chmod 640 tree/item
setfacl -a 0 'user:103:r:fd:allow' tree
setextattr user note original tree/item
/metastore save tree
setfacl -b tree
chmod 600 tree/item
rmextattr user note tree/item
/metastore restore
/metastore diff
/metastore restore
test "$(stat -f %Lp tree/item)" = 640
getextattr user note tree/item | grep -q original
touch tree/child
getfacl -n tree/child | grep -q 'user:103:r'
# ZFS throws a list away when the mode changes, also if only the setuid bit does.
touch special
chown 101:102 special
chmod 6750 special
setfacl -a 0 'user:103:r::deny' special
/metastore save special
getfacl -n special >expected
check() {
    if /metastore diff; then exit 1; else test "$?" = 1; fi
    /metastore restore
    /metastore diff
    test "$(stat -f %Mp%Lp special)" = 6750
    getfacl -n special | cmp - expected
}
test "$(stat -f %Mp%Lp special)" = 6750
chmod 750 special
check
chmod 750 special
setfacl -a 0 'user:103:r::deny' special
check
chown 0:0 special
check
# Nor may it cost the list of a folder when something is made in it.
mkdir shared shared/new
chmod 2750 shared
setfacl -a 0 'user:103:r:fd:allow' shared
/metastore save shared
getfacl -n shared >expected
for list in kept lost; do
    rmdir shared/new
    chmod 750 shared
    if [ $list = kept ]; then setfacl -a 0 'user:103:r:fd:allow' shared; fi
    /metastore restore
    /metastore diff
    test "$(stat -f %Mp%Lp shared)" = 2750
    getfacl -n shared | cmp - expected
    test -d shared/new
done
# Without root, a closed folder is opened for this run. The rules it gets for what
# is made in it must stay, and its old mode must not close it again.
zfs set aclmode=passthrough metatest
mkdir mine
cd mine
mkdir closed closed/new
chmod 750 closed
setfacl -a 0 'user:103:r:fd:allow' closed
printf '%s\n' '{"metastore":1,"fields":["perms"]}' >.metadata
/metastore save
getfacl -qn closed >../expected
rmdir closed/new
setfacl -b closed
chmod 0 closed
chown -R 1234:1234 .
chroot -u 1234 -g 1234 / /bin/sh -c 'cd /tmp/pool/mine && /metastore restore && /metastore diff'
getfacl -qn closed | cmp - ../expected
test -d closed/new
cd /tmp
zpool destroy metatest
