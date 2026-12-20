#!/bin/bash
# install-module.sh -- deploy the /litespeed Webmin module and the
# virtualmin-ols Virtualmin plugin on this host.
#
# Prerequisite: the ols-bridge base install already exists in /opt/ols-bridge
# (install.sh has been run at least once for this VPS).
#
# Safe/idempotent. Does NOT touch ports, Apache, OLS listeners, or the mode.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEBMIN_DIR="${WEBMIN_DIR:-/usr/share/webmin}"
CONF_DIR="${CONF_DIR:-/etc/webmin}"
VSCONF="$CONF_DIR/virtual-server/config"
BRIDGE_BIN=/usr/local/sbin/ols-bridge
MODE_FILE=/etc/ols-bridge/mode
DEFAULT_FPM=1

log() { echo ">> $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

for a in "$@"; do
    case "$a" in
        --no-default-fpm) DEFAULT_FPM=0;;
        -h|--help) echo "usage: $0 [--no-default-fpm]"; exit 0;;
        *) die "unknown option: $a";;
    esac
done

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -d /opt/ols-bridge ] || die "/opt/ols-bridge missing -- run the base install.sh first"
[ -x /opt/ols-bridge/translate.pl ] || die "/opt/ols-bridge/translate.pl missing"
[ -d "$WEBMIN_DIR/virtual-server" ] || die "Virtualmin (virtual-server) not found in $WEBMIN_DIR"

log "Installing ols-bridge CLI -> $BRIDGE_BIN"
install -m 0755 "$SRC/bin/ols-bridge" "$BRIDGE_BIN"

if [ -d "$WEBMIN_DIR/openlitespeed" ] || [ -d "$CONF_DIR/openlitespeed" ]; then
    log "Removing legacy /openlitespeed module (renamed to /litespeed)"
    rm -rf "$WEBMIN_DIR/openlitespeed" "$CONF_DIR/openlitespeed"
fi

log "Installing Webmin module litespeed"
mkdir -p "$WEBMIN_DIR/litespeed" "$CONF_DIR/litespeed"
cp -rf "$SRC/module/litespeed/." "$WEBMIN_DIR/litespeed/"
chmod 0755 "$WEBMIN_DIR/litespeed/"*.cgi
[ -f "$CONF_DIR/litespeed/config" ] || {
    printf 'mode_file=%s\n' "$MODE_FILE" > "$CONF_DIR/litespeed/config"
}

log "Installing Virtualmin plugin virtualmin-ols"
mkdir -p "$WEBMIN_DIR/virtualmin-ols" "$CONF_DIR/virtualmin-ols"
cp -rf "$SRC/module/virtualmin-ols/." "$WEBMIN_DIR/virtualmin-ols/"
[ -f "$CONF_DIR/virtualmin-ols/config" ] || : > "$CONF_DIR/virtualmin-ols/config"

log "Registering virtualmin-ols in $VSCONF plugins="
perl - "$VSCONF" <<'PERL'
use strict; use warnings;
my $file = shift;
my %cfg;
open(my $fh, '<', $file) or die "cannot read $file: $!";
while (my $l = <$fh>) { chomp $l; my ($k,$v)=split(/=/,$l,2); $cfg{$k}=$v; }
close($fh);
my @p = grep { length } split(/\s+/, $cfg{'plugins'} // '');
push(@p, 'virtualmin-ols') if (!grep { $_ eq 'virtualmin-ols' } @p);
$cfg{'plugins'} = join(' ', @p);
open(my $out, '>', "$file.tmp") or die $!;
foreach my $k (sort keys %cfg) { print $out "$k=$cfg{$k}\n"; }
close($out);
rename("$file.tmp", $file) or die $!;
PERL

if [ "$DEFAULT_FPM" = 1 ]; then
    TS="$(date +%s)"
    log "Defaulting new Virtualmin domains to PHP-FPM (OLS consumes fpm pools)"
    cp -p "$VSCONF" "$VSCONF.bak.$TS" 2>/dev/null || true
    perl -0pi -e 's/^php_suexec=.*$/php_suexec=3/m' "$VSCONF"
    grep -q '^php_suexec=' "$VSCONF" || printf 'php_suexec=3\n' >> "$VSCONF"
    for t in 0 1; do
        f="$CONF_DIR/virtual-server/templates/$t"
        [ -f "$f" ] || continue
        cp -p "$f" "$f.bak.$TS" 2>/dev/null || true
        perl -0pi -e 's/^web_php_suexec=.*$/web_php_suexec=3/m' "$f"
        grep -q '^web_php_suexec=' "$f" || printf 'web_php_suexec=3\n' >> "$f"
    done
    log "  backups: $VSCONF.bak.$TS, templates/*.bak.$TS"
fi

log "Ensuring mode file exists (no behaviour change)"
if [ ! -s "$MODE_FILE" ]; then
    "$BRIDGE_BIN" mode > "$MODE_FILE.tmp" && mv "$MODE_FILE.tmp" "$MODE_FILE"
fi

log "Validating OLS config"
"$BRIDGE_BIN" validate || die "OLS config validation failed"

log "Current bridge status:"
"$BRIDGE_BIN" status

cat <<EOF

============================================================
Installed:
  module:  $WEBMIN_DIR/litespeed          (Webmin > Servers > OpenLiteSpeed, URL /litespeed/)
  plugin:  $WEBMIN_DIR/virtualmin-ols     (registered in Virtualmin plugins)
  cli:     $BRIDGE_BIN

Mode is currently: $("$BRIDGE_BIN" mode)
  - mirror : Apache stays the provider, OLS config is kept in sync
  - primary: OLS is the provider (Virtualmin's web feature should be off)

New domains default to PHP-FPM (php_suexec=3) and are created with:
  virtualmin create-domain --domain <dom> ... --web --virtualmin-ols

For an existing domain, mirror it to OLS:
  $BRIDGE_BIN add <domain> --yes

To convert a legacy fcgid domain to fpm (run outside create-domain/Webmin):
  $BRIDGE_BIN convert-fpm <domain>

Note: 'add' never calls modify-web automatically. Converting PHP mode starts
Apache on some hosts, so convert-fpm restores OLS primary mode afterwards.
============================================================
EOF
