#!/bin/sh
set -eu

dir=${RRN_BACKUP_DIR:-$HOME/backups}
to=${RRN_BACKUP_COPY_TO:-}
data_dir=$HOME/.railroad/station
day_of_month_archive=$dir/station-backup-day-$(date +%d).rrnbak

station backup --out "$day_of_month_archive"

case $to in
"")
    echo "this backup has not left the machine: set RRN_BACKUP_COPY_TO in /etc/railroad/backup.conf" >&2
    ;;
/*)
    # An unplugged drive leaves an empty folder on this disk behind.
    if [ ! -d "$to" ] || [ "$(stat -c %d "$to")" = "$(stat -c %d "$data_dir")" ]; then
        echo "$to is not a folder on another drive, so nothing was copied: is the drive mounted?" >&2
        exit 1
    fi
    rsync --times --chmod=F600 "$day_of_month_archive" "$to/"
    ;;
*)
    rsync --times --chmod=F600 --timeout=300 -e 'ssh -o BatchMode=yes -o ConnectTimeout=30' \
        "$day_of_month_archive" "$to/"
    ;;
esac

printf '%s\n%s\n' "$(date +%s)" "$to" >"$data_dir/last-backup.tmp"
mv "$data_dir/last-backup.tmp" "$data_dir/last-backup"
