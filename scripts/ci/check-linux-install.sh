#!/usr/bin/env bash
set -euo pipefail
[ "${CI:-}" = true ] || {
    echo "this changes the machine it runs on: CI only" >&2
    exit 1
}
cd "$(dirname "$0")/../.."

fail() {
    echo "FAIL: $*" >&2
    systemctl status rrn-station rrn-backup rrn-backup.timer --no-pager >&2 || true
    sudo journalctl -u rrn-station -u rrn-backup -u rrn-restored --no-pager | tail -40 >&2
    exit 1
}

wait_for() {
    for _ in $(seq 90); do
        "$@" >/dev/null 2>&1 && return
        sleep 1
    done
    return 1
}

answers() { wait_for sudo -iu railroad rrn whoami; }

digest() { sudo sha256sum "$1" | cut -d' ' -f1; }

runs_the_build() {
    pid=$(systemctl show -p MainPID --value rrn-station)
    [ "$(digest "/proc/$pid/exe")" = "$(digest target/release/station)" ] &&
        cmp target/release/rrn /usr/local/bin/rrn
}

cargo build --release -p rrn-station -p rrn-cli
sudo deploy/linux/install.sh
systemd-analyze verify /usr/local/lib/systemd/system/rrn-station.service

sudo -iu railroad env RRN_PASSPHRASE=ci-only station init
echo ci-only | sudo sh -c 'umask 077; cat > /etc/railroad/passphrase'
sudo chown railroad /etc/railroad/passphrase
sudo systemctl enable --now rrn-station rrn-backup.timer
answers || fail "the service does not answer rrn"
runs_the_build || fail "the service does not run the programs just built"

# A byte on the end stands in for a newer build: the program still runs.
printf x >>target/release/station
printf x >>target/release/rrn
for file in backup.sh rrn-station.service rrn-backup.service rrn-backup.timer; do
    echo '# newer' >>"deploy/linux/$file"
done
sudo deploy/linux/install.sh
answers || fail "the service does not answer rrn after an update"
runs_the_build || fail "after an update the service still runs the old programs"
systemctl is-active rrn-backup.timer || fail "the update stopped the backup timer"
cmp deploy/linux/backup.sh /usr/local/libexec/rrn-backup || fail "the update left an old script"
for unit in rrn-station.service rrn-backup.service rrn-backup.timer; do
    cmp "deploy/linux/$unit" "/usr/local/lib/systemd/system/$unit" ||
        fail "the update left an old $unit"
done
echo "the service runs, and an update reaches it"

sudo -iu railroad rrn governance charter-init \
    --community-id ci --principle "Mutual aid" --right "Any member may contest" >/dev/null
history=$(sudo -iu railroad rrn history)
[ -n "$history" ] || fail "the ledger is empty, so a restore would prove nothing"
address=$(sudo -iu railroad rrn whoami)

record=/var/lib/railroad/.railroad/station/last-backup
name=station-backup-$(cut -c1-8 /etc/machine-id)-day-$(date +%d).rrnbak
copy_to() { echo "RRN_BACKUP_COPY_TO=$1" | sudo tee /etc/railroad/backup.conf >/dev/null; }
status_says() { sudo -iu railroad rrn status | grep "^last nightly backup: $1"; }
# `restart` runs it now even while a retry is waiting, where `start` would wait.
back_up() { timeout 60 sudo systemctl restart rrn-backup; }

status_says "none recorded" || fail "status reports a backup before there was one"

# A run missed overnight is made up as soon as the timer starts.
sudo mkdir -p /mnt/second
sudo mount -t tmpfs -o uid=railroad,mode=0700 tmpfs /mnt/second
copy_to /mnt/second
sudo systemctl stop rrn-backup.timer
sudo touch -d '2 days ago' /var/lib/systemd/timers/stamp-rrn-backup.timer
sudo systemctl start rrn-backup.timer
wait_for sudo test -f "$record" || fail "the timer did not make up the missed backup"
sudo test -f "/mnt/second/$name" || fail "no copy on the second drive"
status_says "0 h ago, copied to /mnt/second$" || fail "status does not show the backup"

before=$(sudo cat "$record")
for nowhere in /var/tmp /mnt/missing mnt/second -n:x railroad@127.0.0.1:nowhere; do
    copy_to "$nowhere"
    if back_up; then fail "a backup that could not be copied to $nowhere succeeded"; fi
    [ "$(sudo cat "$record")" = "$before" ] || fail "a failed copy to $nowhere was recorded"
done
printf 'RRN_BACKUP_DIR=/mnt/second/local\nRRN_BACKUP_COPY_TO=/mnt/second\n' |
    sudo tee /etc/railroad/backup.conf >/dev/null
if back_up; then fail "a copy beside the local backups counted as a second place"; fi

# A failed run tries again by itself. The wait is cut short for this.
sudo mkdir -p /etc/systemd/system/rrn-backup.service.d
printf '[Service]\nRestartSec=5s\n' |
    sudo tee /etc/systemd/system/rrn-backup.service.d/soon.conf >/dev/null
sudo systemctl daemon-reload
copy_to /mnt/later
if back_up; then fail "a backup to a missing folder succeeded"; fi
sudo mkdir /mnt/later
sudo mount -t tmpfs -o uid=railroad,mode=0700 tmpfs /mnt/later
wait_for sudo test -f "/mnt/later/$name" || fail "the failed backup was not tried again"
wait_for status_says "0 h ago, copied to /mnt/later$" || fail "the retry was not recorded"
sudo rm -r /etc/systemd/system/rrn-backup.service.d
sudo systemctl daemon-reload

sudo systemctl start ssh
sudo useradd --create-home --shell /bin/bash backupbox
sudo usermod -p '*' backupbox
echo | sudo -u railroad -H ssh-keygen -q -t ed25519 -N '' >/dev/null
sudo install -d -m 700 -o backupbox -g backupbox /home/backupbox/.ssh
sudo install -m 600 -o backupbox -g backupbox \
    /var/lib/railroad/.ssh/id_ed25519.pub /home/backupbox/.ssh/authorized_keys
sudo -u backupbox mkdir /home/backupbox/backups
ssh-keyscan localhost 2>/dev/null | sudo -u railroad tee /var/lib/railroad/.ssh/known_hosts >/dev/null
copy_to backupbox@localhost:backups
back_up || fail "the copy over SSH failed"
status_says "0 h ago, copied to backupbox@localhost:backups$" || fail "status does not show it"

sudo install -o railroad -g railroad -m 600 "/home/backupbox/backups/$name" /var/lib/railroad/
sudo systemctl stop rrn-station
sudo -iu railroad env RRN_PASSPHRASE_FILE=/etc/railroad/passphrase \
    station restore "$name" --data-dir /var/lib/railroad/restored
sudo systemd-run --unit=rrn-restored -p User=railroad \
    -E RRN_PASSPHRASE_FILE=/etc/railroad/passphrase \
    /usr/local/bin/station --data-dir /var/lib/railroad/restored run
restored() { sudo -iu railroad rrn --socket /var/lib/railroad/restored/station.sock "$@"; }
wait_for restored whoami || fail "the restored station does not answer"
[ "$(restored whoami)" = "$address" ] || fail "the restored station is not the same station"
[ "$(restored history)" = "$history" ] || fail "the restored ledger differs"
restored status | grep -q '^last nightly backup: none recorded' ||
    fail "the restored station reports a backup it never made"
# It holds members out until the operator has reviewed who can act.
review() { sudo -iu railroad station --data-dir /var/lib/railroad/restored restore-review "$@"; }
restored_has() { sudo test -f "/var/lib/railroad/restored/$1"; }
restored_has restore_review.json || fail "the restored station awaits no review"
review --confirm --yes
if restored_has restore_review.json; then fail "the review did not confirm"; fi
sudo systemctl stop rrn-restored
echo "the nightly backup leaves the machine and restores"
