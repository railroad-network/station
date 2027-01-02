#!/usr/bin/env bash
set -euo pipefail
[ "${CI:-}" = true ] || {
    echo "this changes the machine it runs on: CI only" >&2
    exit 1
}
cd "$(dirname "$0")/../.."

fail() {
    echo "FAIL: $*" >&2
    systemctl status rrn-station --no-pager >&2 || true
    sudo journalctl -u rrn-station --no-pager | tail -30 >&2
    exit 1
}

answers() {
    for _ in $(seq 30); do
        sudo -iu railroad rrn whoami >/dev/null 2>&1 && return
        sleep 1
    done
    return 1
}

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
sudo systemctl enable --now rrn-station
answers || fail "the service does not answer rrn"
runs_the_build || fail "the service does not run the programs just built"

# A byte on the end stands in for a newer build: the program still runs.
printf x >>target/release/station
printf x >>target/release/rrn
sudo deploy/linux/install.sh
answers || fail "the service does not answer rrn after an update"
runs_the_build || fail "after an update the service still runs the old programs"
echo "the service runs, and an update reaches it"
