#!/bin/bash
# Robust manual switch between lsws and apache2 -- unlike a bare
# `systemctl stop lsws && systemctl start apache2`, this does NOT trust
# that the LSB-wrapped lsws.service actually released ports 80/443 on
# stop. Confirmed empirically (2026-08-20): systemd logged "Unit process
# ... remains running after unit stopped" for all 4 litespeed processes,
# and apache2's first start attempt failed with "Address already in use"
# -- a real, if brief, outage. Always use this script for a manual
# switch, not the raw systemctl commands.
set -u
TARGET="${1:-}"
if [ "$TARGET" != "ols" ] && [ "$TARGET" != "apache" ]; then
    echo "usage: $0 {ols|apache}" >&2
    exit 1
fi

wait_for_ports_free() {
    for i in $(seq 1 10); do
        if ! ss -tln | grep -qE ':80 |:443 '; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

if [ "$TARGET" = "apache" ]; then
    systemctl stop lsws
    fuser -k 80/tcp 443/tcp >/dev/null 2>&1 || true
    wait_for_ports_free || echo "WARNING: ports still held after 5s, starting apache2 anyway" >&2
    systemctl reset-failed apache2 2>/dev/null || true
    systemctl start apache2
else
    systemctl stop apache2
    fuser -k 80/tcp 443/tcp >/dev/null 2>&1 || true
    wait_for_ports_free || echo "WARNING: ports still held after 5s, starting lsws anyway" >&2
    systemctl reset-failed lsws 2>/dev/null || true
    systemctl start lsws
fi

sleep 1
echo "lsws: $(systemctl is-active lsws)   apache2: $(systemctl is-active apache2)"
ss -tlnp | grep -E ':80 |:443 '
