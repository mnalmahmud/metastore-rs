#!/bin/sh
# Check what only root can restore, on any Unix, with the program named in $1.
# It works in a temporary folder and changes nothing else.
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
set -eux
umask 022
dir=$(mktemp -d /tmp/metastore.XXXXXX)
finish() {
    if command -v chflags >/dev/null; then chflags -R 0 "$dir"; fi
    rm -rf "$dir"
}
trap finish EXIT
# Another user must be able to start it too.
chmod 755 "$dir"
metastore=$dir/metastore
install -m 755 "$1" "$metastore"
cd "$dir"

# Owner, group and mode of each path. Linux and the BSDs name them differently.
if stat -c %u . >/dev/null 2>&1; then
    show() { stat -c '%n %u:%g:%04a' "$@"; }
else
    show() { stat -f '%N %u:%g:%Mp%Lp' "$@"; }
fi
differs() {
    status=0
    "$metastore" diff || status=$?
    [ "$status" = 1 ]
}
mkdir tree tree/empty
touch tree/item tree/tool
ln -s item tree/link
chown 101:102 tree/item tree/tool tree/empty
chown -h 103:104 tree/link
chown 103:104 tree
chmod 640 tree/item
chmod 6755 tree/tool # after chown, which clears these bits
chmod 1770 tree
chmod 700 tree/empty
all="tree tree/empty tree/item tree/link tree/tool"
# shellcheck disable=SC2086 # a list of names
before=$(show $all)
"$metastore" save tree
"$metastore" diff

chown -h 0:0 tree tree/item tree/link tree/tool
chmod 755 tree
chmod 600 tree/item
rmdir tree/empty
differs
"$metastore" restore
# shellcheck disable=SC2086
[ "$(show $all)" = "$before" ]
"$metastore" diff
"$metastore" restore

# A file that even root cannot change until its flag is gone. OpenBSD does not
# let anyone clear the system's own flags while it runs.
if command -v chflags >/dev/null; then
    flag=schg
    if [ "$(sysctl -n kern.securelevel)" -gt 0 ]; then flag=uchg; fi
    chflags $flag tree/item
    flags=$(stat -f %f tree/item) # OpenBSD cannot print the names
    "$metastore" save tree
    chflags 0 tree/item
    differs
    "$metastore" restore
    [ "$(stat -f %f tree/item)" = "$flags" ]
    sed 's/"rw-r-----"/"rw----r--"/' .metadata >changed
    mv changed .metadata
    differs
    "$metastore" restore
    show tree/item | grep -q '101:102:0604$'
    [ "$(stat -f %f tree/item)" = "$flags" ]
    "$metastore" diff
fi
if [ "$(uname -s)" = Darwin ]; then
    chmod +a 'nobody allow read' tree/tool
    "$metastore" save tree
    chmod -N tree/tool
    differs
    "$metastore" restore
    # shellcheck disable=SC2010 # only ls shows the list
    ls -le tree/tool | grep -q 'nobody allow read'
    "$metastore" diff
fi

# Times are restored on files of others, also on one that a flag protects.
if stat -c %Y . >/dev/null 2>&1; then
    seen() { stat -c '%n %Y' times times/in times/in/item; }
else
    seen() { stat -f '%N %m' times times/in times/in/item; }
fi
age() { for p in times/in/item times/in times; do touch -t "$1" $p; done; }
mkdir times times/in
touch times/in/item
chown -R 101:102 times
age 200101020304
if command -v chflags >/dev/null; then chflags "$flag" times/in/item; fi
before=$(seen)
if command -v chflags >/dev/null; then flags=$(stat -f %f times/in/item); fi
list='["perms","owner","group","flags.immutable","flags.user_immutable","time"]'
echo "{\"metastore\":1,\"fields\":$list,\"paths\":[\"times\"]}" >.metadata
"$metastore" save
if command -v chflags >/dev/null; then chflags 0 times/in/item; fi
age 201001020304
if command -v chflags >/dev/null; then chflags "$flag" times/in/item; fi
differs
"$metastore" restore
[ "$(seen)" = "$before" ]
"$metastore" diff
if command -v chflags >/dev/null; then [ "$(stat -f %f times/in/item)" = "$flags" ]; fi

# A snapshot made with sudo belongs to the owner of its folder.
mkdir owned
touch owned/item
chown 101:102 owned
(cd owned && "$metastore" save)
[ "$(show owned/.metadata)" = 'owned/.metadata 101:102:0644' ]
# It goes to root once it says what only root may see.
if [ "$(uname -s)" = Linux ]; then
    logs='["log_closed",{"who":"everyone","log":["read"],"on":["success"]},"rw-r--r--"]'
    printf '%s\n' '{"metastore":1,"paths":["item"]}' \
        "{\"path\":\"item\",\"type\":\"file\",\"perms\":$logs}" >owned/.metadata
    chmod 600 owned/item
    (cd owned && "$metastore" save) 2>notes
    grep -q 'belongs to root' notes
    grep -q '"log_closed"' owned/.metadata
    [ "$(show owned/.metadata)" = 'owned/.metadata 0:0:0600' ]
    # Also if nothing else changes, as after a checkout by its former owner.
    chown 101:102 owned/.metadata
    (cd owned && "$metastore" save)
    [ "$(show owned/.metadata)" = 'owned/.metadata 0:0:0600' ]
fi

# Nobody may remove the folders of others, also not where all may add some.
mkdir check check/foreign
printf '%s\n' '{"metastore":1}' '{"path":".","type":"dir"}' >check/.metadata
for mode in 1777 755; do
    chmod $mode check
    if SHELL=/bin/sh su -m nobody -c "cd '$dir/check' && '$metastore' restore --prune" 2>denial; then
        exit 1
    fi
    cat denial
    # The systems disagree on the words where only the owner may remove it.
    grep -Eq 'Operation not permitted|Permission denied' denial
    grep -q '^error: foreign: not removed' denial
    [ -d check/foreign ]
done
echo 'root tests passed'
