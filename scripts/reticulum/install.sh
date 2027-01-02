#!/usr/bin/env bash
# Installs the radio software listed in requirements.txt into a virtual
# environment of its own. pip takes only the listed files, checks each against
# its recorded hash, and compiles nothing. No root, and the system Python is not
# changed. A run that is refused, or fails while installing, leaves the previous
# install as it was.
#
#   scripts/reticulum/install.sh [directory]     # default ~/.local/share/rrn-reticulum
#   PYTHON=python3.13 scripts/reticulum/install.sh
set -euo pipefail
unset CDPATH # with it set, cd prints the directory into the substitutions below
umask 022    # a station running as another user has to be able to run what this installs

die() {
  echo "install.sh: $*" >&2
  exit 1
}

here=$(cd "$(dirname "$0")" && pwd)
python=${PYTHON:-python3}
dir=${1:-$HOME/.local/share/rrn-reticulum}

"$python" -I -c 'import sys; sys.exit(not (3, 11) <= sys.version_info[:2] <= (3, 15))' ||
  die "needs Python 3.11 to 3.15; set PYTHON to one (see requirements.in)"

mkdir -p "$dir/bin"
dir=$(cd "$dir" && pwd)
[ -L "$dir/venv" ] || [ ! -e "$dir/venv" ] ||
  die "$dir/venv exists and this script did not make it; move it away first"

new=$(mktemp -d "$dir/venv.XXXXXX")
trap 'rm -rf "$new"' EXIT
chmod 755 "$new" # mktemp allows only this user, but the station may run as another
"$python" -I -m venv "$new"

# No pip settings from the environment or from pip.conf: they could add another
# index or source.
pip() {
  PIP_CONFIG_FILE=/dev/null "$new/bin/python" -I -m pip --isolated --disable-pip-version-check "$@"
}
pip install --require-hashes --no-deps --only-binary=:all: -r "$here/requirements.txt" ||
  die "refused; nothing was changed (requirements.in says which systems are covered)"
# --no-deps installs only what is listed, so a dependency nobody listed shows here.
pip check || die "the list is incomplete; nothing was changed"

old=$(readlink "$dir/venv" || true)
trap - EXIT
ln -sfn "${new##*/}" "$dir/venv"
for tool in "$dir"/venv/bin/rn* "$dir"/venv/bin/lxmd; do
  [ ! -x "$tool" ] || ln -sf "../venv/bin/${tool##*/}" "$dir/bin/"
done
case $old in venv.??????) rm -rf "${dir:?}/$old" ;; esac

cat <<EOF

Installed. Restart a station that is already running, so that it uses this install.
  rnsd:   $dir/venv/bin/rnsd
  Python: $dir/venv/bin/python

For rnsd, rnstatus, rnodeconf and the other tools in this shell:
  export PATH="$dir/bin:\$PATH"

For the station, change these lines in the sections config.toml already has
(do not add the sections a second time):
  [sidecar]
  rnsd_path = "$dir/venv/bin/rnsd"
  [lora]
  adapter_python = "$dir/venv/bin/python"
EOF
