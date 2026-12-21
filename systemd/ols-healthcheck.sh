#!/bin/bash
# Second safety net beyond systemd's own failure detection: catches a
# process that stays alive (so OnFailure= never fires) but stops answering
# requests. On N consecutive failures for ANY installed domain, fails over
# to Apache the same way apache-failover.sh does (the fallback is VPS-wide:
# OLS is either serving everything on this box or Apache is, so one
# unhealthy domain is enough to trigger it). Run periodically by
# ols-healthcheck.timer.
#
# Domain-agnostic: loops over every /etc/ols-bridge/*.env written by
# install.sh, so it works unmodified whether the VPS has one domain or
# several -- nothing hardcoded here.
set -u
LOG=/var/log/ols-sync/healthcheck.log
STATE_DIR=/run/ols-sync
FAILOVER_FLAG="$STATE_DIR/healthcheck.failover"
THRESHOLD=3
mkdir -p "$(dirname "$LOG")" "$STATE_DIR"
ts() { date '+%Y-%m-%d %H:%M:%S'; }

# Only meaningful once lsws actually owns 80/443 -- if apache2 is currently
# active (steady-state-not-yet-cutover, or already failed over), there is
# nothing for this check to do. Note: do NOT remove FAILOVER_FLAG here --
# it is what tells ols-reconcile that Apache is serving because of a
# deliberate healthcheck failover, not because of Virtualmin collectinfo.
if ! systemctl is-active --quiet lsws; then
    rm -f "$STATE_DIR"/healthcheck.*.failcount
    exit 0
fi

shopt -s nullglob
env_files=(/etc/ols-bridge/*.env)
shopt -u nullglob
if [ "${#env_files[@]}" -eq 0 ]; then
    echo "[$(ts)] no /etc/ols-bridge/*.env files found -- nothing to check" >> "$LOG"
    exit 0
fi

trigger_failover=0
all_ok=1
for env_file in "${env_files[@]}"; do
    vh_name="$(basename "$env_file" .env)"
    DOMAIN=""
    # shellcheck source=/dev/null
    . "$env_file"
    [ -n "$DOMAIN" ] || continue

    state="$STATE_DIR/healthcheck.${vh_name}.failcount"
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $DOMAIN" "http://127.0.0.1/" 2>/dev/null)

    if [ "$code" -ge 200 ] 2>/dev/null && [ "$code" -lt 500 ]; then
        rm -f "$state"
        continue
    fi

    count=0
    [ -f "$state" ] && count=$(cat "$state")
    count=$((count + 1))
    all_ok=0
    echo "$count" > "$state"
    echo "[$(ts)] healthcheck failed for $DOMAIN (http_code=$code), consecutive failures=$count" >> "$LOG"

    if [ "$count" -ge "$THRESHOLD" ]; then
        trigger_failover=1
    fi
done

if [ "$trigger_failover" -eq 1 ]; then
    echo "[$(ts)] threshold reached -- lsws appears wedged (alive but not answering), failing over to apache2" >> "$LOG"
    # Record that Apache is serving because of THIS failover, so
    # ols-reconcile does not mistake it for Virtualmin collectinfo
    # interference and flip back to a broken OLS one minute later.
    ts > "$FAILOVER_FLAG"
    systemctl stop lsws
    if systemctl start apache2; then
        echo "[$(ts)] apache2 started successfully after wedged-lsws failover" >> "$LOG"
    else
        echo "[$(ts)] CRITICAL: apache2 failed to start after wedged-lsws failover -- site is DOWN, manual intervention required" >> "$LOG"
    fi
    rm -f "$STATE_DIR"/healthcheck.*.failcount
elif [ "$all_ok" -eq 1 ]; then
    # Full healthy pass while lsws is serving: no stale failover marker.
    rm -f "$FAILOVER_FLAG"
fi
