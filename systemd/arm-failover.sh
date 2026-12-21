#!/bin/bash
# Installs the lsws<->apache2 Conflicts=/OnFailure= systemd drop-ins.
#
# RUN THIS ONLY IMMEDIATELY BEFORE THE REAL PORT CUTOVER (i.e. right
# before changing the *Test listener(s) in httpd_config.conf from
# :18080/:18443 to :80/:443 and running `switch-webserver.sh ols`) --
# NOT as part of base install.sh.
#
# Why: confirmed by a real incident (2026-08-20, bhome.shop). install.sh
# used to install these drop-ins unconditionally during base setup. The
# next `systemctl restart lsws` -- even one only meant to reload a
# still-test-port-only config, done routinely while validating before
# cutover -- triggered Conflicts= and stopped Apache, while lsws wasn't
# listening on 80/443 yet. Nothing served the site until the mistake was
# caught. Keeping this as a separate, deliberate step means Apache stays
# untouched by any lsws restart until the operator has actually decided
# to cut over.
set -euo pipefail
# Fixed path, NOT relative to this script's own location -- install.sh
# copies the whole package (including this systemd/ dir) to
# /opt/ols-bridge/, but this script itself gets installed standalone
# into /usr/local/bin/, so `dirname "${BASH_SOURCE[0]}"` would resolve
# to /usr/local/bin once installed, not the package dir. Confirmed
# broken this way in practice (2026-08-21, bhome.shop cutover attempt).
INSTALL_DIR=/opt/ols-bridge

mkdir -p /etc/systemd/system/lsws.service.d /etc/systemd/system/apache2.service.d
cp "$INSTALL_DIR/systemd/lsws-override.conf"    /etc/systemd/system/lsws.service.d/override.conf
cp "$INSTALL_DIR/systemd/apache2-override.conf" /etc/systemd/system/apache2.service.d/override.conf
systemctl daemon-reload
echo "Failover armed: lsws.service and apache2.service now Conflicts= each other."
echo "From this point on, starting either one stops the other -- proceed with the real cutover now."
