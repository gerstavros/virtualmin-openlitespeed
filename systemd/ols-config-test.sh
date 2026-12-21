#!/bin/bash
# Wrapper around `openlitespeed -t`. The raw exit code is NOT a reliable
# pass/fail signal -- confirmed empirically (2026-08-20): a clean config
# with only benign warnings (e.g. the stock Example vhost's uid/gid notes)
# exits 1, while a config with an actually-unrecognized directive also
# exited 0 with only a [WARN]. What IS meaningful is the presence of a
# genuine [ERROR] line (excluding the harmless "already running" message
# that only appears for non -t invocations, kept here defensively). Used
# as lsws.service's ExecStartPre -- must not block startup on the routine
# noise above.
set -u
OUT=$(/usr/local/lsws/bin/openlitespeed -t 2>&1)
echo "$OUT"
if echo "$OUT" | grep '\[ERROR\]' | grep -qv 'is running'; then
    exit 1
fi
exit 0
