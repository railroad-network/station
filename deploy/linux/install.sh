#!/bin/sh
set -eu

[ "$(id -u)" -eq 0 ] || {
    echo "run this with sudo" >&2
    exit 1
}
repo=$(cd "$(dirname "$0")/../.." && pwd)
for program in station rrn; do
    [ -x "$repo/target/release/$program" ] || {
        echo "$repo/target/release/$program is missing: build first" >&2
        exit 1
    }
done

id railroad >/dev/null 2>&1 ||
    useradd --system --user-group --create-home --home-dir /var/lib/railroad \
        --shell /bin/bash railroad
install -m 0755 "$repo/target/release/station" "$repo/target/release/rrn" /usr/local/bin/
install -D -m 0755 "$repo/deploy/linux/backup.sh" /usr/local/libexec/rrn-backup
for unit in rrn-station.service rrn-backup.service rrn-backup.timer; do
    install -D -m 0644 "$repo/deploy/linux/$unit" "/usr/local/lib/systemd/system/$unit"
done
install -d -m 0755 /etc/railroad
systemctl daemon-reload
systemctl try-restart rrn-station rrn-backup.timer
echo "station and rrn are installed in /usr/local/bin"
