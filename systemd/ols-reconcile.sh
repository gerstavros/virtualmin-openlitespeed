#!/bin/bash
# Countermeasure for a confirmed Virtualmin behavior (2026-08-21,
# bhome.shop): a Webmin-internal cron job runs
# /usr/share/webmin/virtual-server/collectinfo.pl at minutes 4 and 34 of
# every hour (see /etc/webmin/webmincron/crons/*.cron, mins=4,34), which
# -- as a side effect of Virtualmin's own info-collection bootstrap,
# unaware this domain is bridged to OLS -- calls `systemctl start
# apache2`. Because of the deliberate lsws<->apache2 Conflicts=
# (arm-failover.sh), that silently kills our running OLS every ~30
# minutes. This script runs frequently and switches back to OLS whenever
# it finds apache2 running in its place -- but ONLY when lsws stopped
# CLEANLY (confirmed via `systemctl is-failed`, not "failed"), never when
# lsws is in a genuine failed/crashed state -- that distinction is what
# keeps this from fighting a real OLS problem or the ExecStopPost/
# OnFailure=/healthcheck fallback machinery that deliberately failed over
# for a real reason.
set -u
LOG=/var/log/ols-sync/reconcile.log
mkdir -p "$(dirname "$LOG")"
ts() { date '+%Y-%m-%d %H:%M:%S'; }

shopt -s nullglob
env_files=(/etc/ols-bridge/*.env)
shopt -u nullglob
[ "${#env_files[@]}" -eq 0 ] && exit 0

# Only relevant if apache2 is currently the one serving.
systemctl is-active --quiet apache2 || exit 0

# Never undo a deliberate healthcheck-driven failover. ols-healthcheck.sh
# records the failover in this flag; it is only cleared by a later full
# healthy pass with lsws running again (or manually by the admin).
if [ -f /run/ols-sync/healthcheck.failover ]; then
    exit 0
fi

# Never fight a genuine OLS failure: is-failed returns "failed" only for
# a crashed/validation-rejected unit, not for a clean `systemctl stop`.
if [ "$(systemctl is-failed lsws 2>/dev/null)" = "failed" ]; then
    exit 0
fi

# Don't fight a deliberate healthcheck-driven failover either -- if any
# domain has a recent recorded healthcheck failure, leave apache2 alone.
if ls /run/ols-sync/healthcheck.*.failcount >/dev/null 2>&1; then
    exit 0
fi

echo "[$(ts)] apache2 active, lsws cleanly stopped, no recorded healthcheck failure -- reconciling back to lsws (likely Virtualmin collectinfo.pl interference, see openlightspeed.txt)" >> "$LOG"
systemctl reset-failed lsws 2>/dev/null
if systemctl start lsws; then
    echo "[$(ts)] lsws restarted successfully" >> "$LOG"
else
    echo "[$(ts)] lsws failed to restart -- leaving apache2 in place, will not retry until next reconcile cycle" >> "$LOG"
fi
