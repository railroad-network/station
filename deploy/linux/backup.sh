#!/bin/sh
set -eu

dir=${RRN_BACKUP_DIR:-$HOME/backups}
to=${RRN_BACKUP_COPY_TO:-}
data_dir=$HOME/.railroad/station
# Two machines may share one destination.
machine=$(cut -c1-8 /etc/machine-id)
day_of_month_archive=$dir/station-backup-$machine-day-$(date +%d).rrnbak

device() { stat -L -c %d "$1"; }

station backup --out "$day_of_month_archive"

case $to in
"")
    echo "this backup has not left the machine: set RRN_BACKUP_COPY_TO in /etc/railroad/backup.conf" >&2
    ;;
/*)
    # An unplugged drive leaves an empty folder on this disk behind.
    if [ ! -d "$to" ] || [ "$(device "$to")" = "$(device "$data_dir")" ] ||
        [ "$(device "$to")" = "$(device /)" ] || [ "$(device "$to")" = "$(device "$dir")" ]; then
        echo "$to is not a folder on another drive, so nothing was copied: is the drive mounted?" >&2
        exit 1
    fi
    rsync --times --chmod=F600 -- "$day_of_month_archive" "$to/"
    sync -f "$to"
    ;;
[!-]*:?*)
    rsync --times --chmod=F600 --timeout=300 -e 'ssh -o BatchMode=yes -o ConnectTimeout=30' \
        -- "$day_of_month_archive" "$to/"
    ;;
*)
    echo "RRN_BACKUP_COPY_TO=$to is neither a full path nor user@host:folder" >&2
    exit 1
    ;;
esac

printf '%s\n%s\n' "$(date +%s)" "$to" >"$data_dir/last-backup.tmp"
mv "$data_dir/last-backup.tmp" "$data_dir/last-backup"
