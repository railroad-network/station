#!/bin/bash
# usage: crash.sh <station-binary> <workdir> <kill-on-shred-call-N>
set -u
ST=$1; W=$2; N=$3
rm -rf $W; mkdir -p $W/fake; cd $W
export RRN_PASSPHRASE=old-pass RRN_NEW_PASSPHRASE=new-pass
$ST --data-dir boot init >/dev/null
cp boot/config.toml config.plain
h() { d=$(mktemp -d $W/h.XXXX); $ST --data-dir $d init 2>/dev/null | head -n1; }
h1=$(h); h2=$(h); h3=$(h)
cat > fake/shred <<SH
#!/bin/sh
c=\$(cat $W/count 2>/dev/null || echo 0); c=\$((c+1)); echo \$c > $W/count
if [ \$c -ge $N ]; then echo "SHIM: shred call \$c on \$*: SIGKILL migration pid \$PPID" >&2; kill -9 \$PPID; sleep 2; exit 1; fi
exec /usr/bin/shred "\$@"
SH
chmod +x fake/shred
PATH=$W/fake:$PATH $ST --data-dir boot encrypt-in-place --holder $h1 --holder $h2 --holder $h3 --threshold 2 >out.stdout 2>out.stderr
echo "== encrypt-in-place exit=$?  stdout_bytes=$(wc -c <out.stdout)  shard_payloads_printed=$(grep -c 'rrnrecover\|rrnshard' out.stdout out.stderr | paste -sd' ')"
grep SHIM out.stderr
echo "== config profile: $(grep at_rest boot/config.toml)"
echo "== boot dir: $(ls boot | paste -sd' ')"
mountpoint -q boot/state && echo "== state volume MOUNTED" || echo "== state volume not mounted"
echo "== [no reboot] station status:"; $ST --data-dir boot status 2>&1 | tail -4
echo "== [no reboot] station run (new passphrase):"; RRN_PASSPHRASE=new-pass timeout 15 $ST --data-dir boot run 2>&1 | tail -2
echo "== simulate reboot: unmount, close mapping, detach loop"
umount boot/state; for m in $(ls /dev/mapper | grep rrnstate); do cryptsetup close $m; done; losetup -D
echo "== [after reboot] station run:"; RRN_PASSPHRASE=new-pass timeout 15 $ST --data-dir boot run 2>&1 | tail -2
echo "== [after reboot] station unlock (any shards to answer it? none were printed):"; timeout 5 $ST --data-dir boot unlock </dev/null 2>&1 | tail -2
echo "== plaintext wallet still opens with old passphrase? $(test -e boot/wallet.rrnwallet && echo present || echo ABSENT)"
ls boot
