#!/usr/bin/env bash
# update-panel.sh - deploy just the operator panel, no full kit needed.
#
# From your PC:
#   scp -P <ssh-port> -r vps-kit/panel user@<vps>:/tmp/
#   ssh -p <ssh-port> user@<vps> 'sudo bash /opt/rbh-builder/tools/update-panel.sh /tmp/panel'
#
# The panel is a few hundred KB (Flask app + templates + CSS) - this replaces
# it in place and restarts the service. Everything else on the box is untouched.
set -euo pipefail

SRC="${1:-}"
[[ -n "$SRC" ]] || { echo "usage: update-panel.sh <panel-dir>" >&2; exit 1; }
[[ -f "$SRC/app.py" ]] || { echo "[!] $SRC does not look like the panel dir (no app.py)" >&2; exit 1; }

DEST=/opt/rbh-builder/panel
mkdir -p "$DEST"
cp -a "$SRC/." "$DEST/"
systemctl restart rbh-panel
sleep 1
systemctl is-active rbh-panel
echo "[+] panel updated from $SRC"
