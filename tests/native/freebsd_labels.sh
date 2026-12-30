#!/bin/sh
# Check Biba, MLS and LOMAC labels as root with the program named in $1. The
# modules must be loaded at boot. Only for a machine that is thrown away
# afterwards. Create /.metastore-test-guest to confirm.
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] && [ -f /.metastore-test-guest ] || exit 1
set -ex
for policy in biba mls lomac; do kldstat -q -m "mac_$policy"; done
install -m 755 "$1" /metastore
mkdir /tmp/labels
volume=$(mdconfig -a -t swap -s 64m)
case "$volume" in md[0-9]*) ;; *) exit 1 ;; esac
newfs -U -l "/dev/$volume"
mount "/dev/$volume" /tmp/labels
cd /tmp/labels
touch labeled
/metastore save labeled
cat .metadata
if grep -q "mac_" .metadata; then exit 1; fi
/metastore diff
for policy in biba mls lomac; do
    grep -q "$policy" .metadata
    setfmac "$policy/equal" labeled
    getfmac -l "$policy" labeled
    if /metastore diff; then exit 1; else test "$?" = 1; fi
    /metastore restore
    /metastore diff
    getfmac -l "$policy" labeled
done
