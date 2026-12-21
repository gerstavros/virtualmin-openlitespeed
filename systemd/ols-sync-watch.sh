#!/bin/bash
# Watches the REAL Apache vhost conf + the domain's REAL .htaccess (and the
# SSL material Virtualmin/Let's Encrypt renews in place) for changes, and
# runs translate.pl --reload after a short debounce. Watches the
# *directories*, not just the files -- WordPress and most editors write via
# temp-file-then-rename, which orphans an inotify watch bound to a single
# file's inode.
#
# Domain-parameterized: invoked as `ols-sync-watch.sh <vh_name>` by
# ols-sync@<vh_name>.service, reads /etc/ols-bridge/<vh_name>.env (written
# by install.sh) for this domain's paths -- nothing hardcoded here.
set -u
VH_NAME="${1:?usage: ols-sync-watch.sh <vh_name>}"
ENV_FILE="/etc/ols-bridge/${VH_NAME}.env"
[ -f "$ENV_FILE" ] || { echo "missing $ENV_FILE" >&2; exit 1; }
# shellcheck source=/dev/null
. "$ENV_FILE"

INSTALL_DIR="${INSTALL_DIR:-/opt/ols-bridge}"
TRANSLATE="$INSTALL_DIR/translate.pl"
APACHE_CONF_DIR="$(dirname "$APACHE_CONF")"
HTACCESS_DIR="$(dirname "$HTACCESS")"
SSL_DIR="${SSL_DIR:-}"
DEBOUNCE_SECS=2

pending_pid=""

run_translate() {
    perl "$TRANSLATE" --domain "$DOMAIN" --vh-name "$VH_NAME" \
        --apache-conf "$APACHE_CONF" --htaccess "$HTACCESS" \
        --log-file "/var/log/ols-sync/${VH_NAME}.log" --reload
}

debounced_trigger() {
    if [ -n "$pending_pid" ] && kill -0 "$pending_pid" 2>/dev/null; then
        kill "$pending_pid" 2>/dev/null
    fi
    ( sleep "$DEBOUNCE_SECS" && run_translate ) &
    pending_pid=$!
}

watch_dirs=("$APACHE_CONF_DIR" "$HTACCESS_DIR")
[ -n "$SSL_DIR" ] && [ -d "$SSL_DIR" ] && watch_dirs+=("$SSL_DIR")

inotifywait -m -e modify,create,delete,moved_to,attrib \
    "${watch_dirs[@]}" 2>/dev/null |
while read -r _dir _events _file; do
    debounced_trigger
done
