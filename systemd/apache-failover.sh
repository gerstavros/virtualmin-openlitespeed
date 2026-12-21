#!/bin/bash
# Triggered by lsws.service's OnFailure=. Confirms lsws really failed, makes
# sure 80/443 are free, and starts Apache so there is no visitor-facing
# downtime. Logs loudly so a human notices -- this is a *fallback*, not a
# silent permanent state; recovery back to OLS is manual (see plan §4).
set -u
LOG=/var/log/ols-sync/failover.log
mkdir -p "$(dirname "$LOG")"
ts() { date '+%Y-%m-%d %H:%M:%S'; }

state=$(systemctl is-failed lsws 2>/dev/null)
if [ "$state" != "failed" ]; then
    echo "[$(ts)] apache-failover triggered but lsws is not in 'failed' state (state=$state) -- not acting, possible race" >> "$LOG"
    exit 0
fi

echo "[$(ts)] lsws confirmed failed -- ensuring ports 80/443 are free and starting apache2" >> "$LOG"

# Belt-and-suspenders: Conflicts= should already have stopped lsws's
# listeners, but a wedged process might not release the socket promptly.
fuser -k 80/tcp 443/tcp >/dev/null 2>&1 || true
sleep 1

if systemctl start apache2; then
    echo "[$(ts)] apache2 started successfully -- serving as fallback" >> "$LOG"
else
    echo "[$(ts)] CRITICAL: apache2 failed to start during failover -- site is DOWN, manual intervention required" >> "$LOG"
    exit 1
fi
