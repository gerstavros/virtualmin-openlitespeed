package Virtualmin::OLSBridge::Generator;
# Turns the structured data Parser.pm extracted into native OpenLiteSpeed
# config text. Never writes files directly (see translate.pl for the
# atomic-write + reload orchestration) -- these subs just return strings,
# so they're easy to unit-test and easy to reuse from a future
# virtual_feature.pl (Phase 2).
use strict;
use warnings;

# sslProtocol bitmask per OpenLiteSpeed convention: 1=SSLv3 2=TLSv1.0
# 4=TLSv1.1 8=TLSv1.2 16=TLSv1.3. 24 = TLSv1.2+TLSv1.3 only, matching
# Apache's "SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1". Verify this
# empirically (openssl s_client --tls1_1 must fail, --tls1_2 must pass)
# the first time this runs against a real listener -- do not trust blindly.
use constant SSL_PROTOCOL_TLS12_PLUS => 24;

sub vhconf {
    my (%args) = @_;
    my $d = $args{data};              # parsed vhost conf (Parser::parse_vhost_conf)
    my $rewrite_lines = $args{rewrite_lines} || [];  # from rewrite_rule_lines() below
    my $extra_headers = $args{extra_headers} || [];  # real (non-caching-hint) Header set lines from .htaccess
    my $denied_files = $args{denied_files} || [];    # from .htaccess <Files> deny-all blocks
    my $limit_request_body = $args{limit_request_body};
    my $vh_name = $args{vh_name};

    die "No docroot parsed\n" unless $d->{docroot};

    # Virtualmin "domain suspended" state (AliasMatch, see Parser.pm) --
    # confirmed on real examples (audit 2026-09-14) that the rest of the
    # vhost is still fully present/configured but never reached, since
    # AliasMatch wins Apache's URL-to-filename translation ahead of
    # everything else. A minimal vhost that only ever serves the suspend
    # page replicates the same effective behavior without needing to
    # reproduce Apache's exact internal phase-ordering -- and skips PHP
    # entirely, since nothing can ever reach it anyway.
    return _suspended_vhconf($d, $extra_headers) if $d->{suspended_target};

    die "No php_socket parsed\n" unless $d->{php_socket};

    my ($apex, @aliases) = @{ $d->{server_names} };
    my $extproc_name = "fcgi_$vh_name";

    my @out;
    push @out, "docRoot                  $d->{docroot}";
    push @out, "vhDomain                  $apex" if $apex;
    push @out, "vhAliases                 " . join(' ', @aliases) if @aliases;
    push @out, "enableGzip                1";
    push @out, "";

    push @out, "index  {";
    if ($d->{directory_index}) {
        push @out, "  indexFiles              " . join(', ', @{ $d->{directory_index} });
    }
    push @out, "  useServer               0";
    push @out, "}";
    push @out, "";

    push @out, "context / {";
    push @out, "  location                \$DOC_ROOT/";
    push @out, "  allowBrowse             1";
    if (defined $limit_request_body) {
        # Real upload-size cap (audit 2026-09-14: Apache's
        # `LimitRequestBody <bytes>` in .htaccess). Field name/placement
        # not yet empirically verified against a live openlitespeed -t --
        # server-level `maxReqBodySize` is confirmed (httpd_config.conf's
        # tuning{} block); this per-context form should be checked before
        # the first real site using it is migrated.
        push @out, "  maxReqBodySize          $limit_request_body";
    }
    if (@$extra_headers) {
        push @out, "  extraHeaders            <<<END_extraHeaders";
        for my $h (@$extra_headers) {
            push @out, "$h->{name}: $h->{value}";
        }
        push @out, "END_extraHeaders";
    }
    push @out, "  rewrite  {";
    push @out, "    enable                1";
    # Inlined, not RewriteFile: OLS's own docs (Rewrite_Help.html) don't
    # document RewriteFile's path-resolution rule, and "just copy and
    # paste rewrite directives" directly into the rewrite block is the
    # explicitly documented, unambiguous path -- avoids a silent
    # file-not-found that would quietly break every permalink.
    for my $line (@$rewrite_lines) {
        push @out, "    $line";
    }
    push @out, "  }";
    push @out, "}";
    push @out, "";

    # Vhost-level (non-document-root) rewrite rules -- HTTPS-enforce,
    # www-canonicalize, RedirectMatch-derived rules, etc. Per OLS's own
    # docs these belong in the vhost's own top-level rewrite block, not a
    # context's (that's reserved for document-root-scoped .htaccess
    # rules, emitted above).
    if (@{ $d->{vhost_rewrite_rules} || [] }) {
        push @out, "rewrite {";
        push @out, "  enable                  1";
        for my $line (@{ $d->{vhost_rewrite_rules} }) {
            push @out, "  $line";
        }
        push @out, "}";
        push @out, "";
    }

    # Security-critical unconditional-deny files (audit 2026-09-14: the
    # "All In One WP Security" plugin's .user.ini/wp-config.php/.htaccess/
    # debug.log protection). No trailing slash -- OLS context paths
    # without one are exact-match, same convention already relied on for
    # the ScriptAlias-derived contexts above. Syntax (accessControl deny
    # *) not yet empirically verified against a live openlitespeed -t --
    # check before the first real site using this is migrated.
    for my $fname (@{ $denied_files }) {
        push @out, "context /$fname {";
        push @out, "  location                \$DOC_ROOT/$fname";
        push @out, "  allowBrowse             0";
        push @out, "  accessControl  {";
        push @out, "    deny                  *";
        push @out, "  }";
        push @out, "}";
        push @out, "";
    }

    my @realms;
    for my $alias (@{ $d->{cgi_aliases} || [] }) {
        push @out, "context $alias->{url} {";
        push @out, "  location                $alias->{path}";
        push @out, "  allowBrowse             1";
        push @out, "  type                    cgi";
        if ($alias->{auth}) {
            my $realm_name = "Realm_" . ($alias->{url} =~ s{[^a-zA-Z0-9]}{_}gr);
            push @out, "  required user           *";
            push @out, "  authName                \"$alias->{auth}{authname}\"";
            push @out, "  realm                   $realm_name";
            push @realms, { name => $realm_name, htpasswd => $alias->{auth}{authuserfile} };
        }
        push @out, "}";
        push @out, "";
    }
    for my $realm (@realms) {
        push @out, "realm $realm->{name} {";
        push @out, "  userDB {";
        push @out, "    location              $realm->{htpasswd}";
        push @out, "  }";
        push @out, "}";
        push @out, "";
    }

    push @out, "extprocessor $extproc_name {";
    push @out, "  type                    fcgi";
    push @out, "  address                 uds://$d->{php_socket}";
    # NOT 10 (the OLS Example vhost's own default, blindly copied at
    # first) -- confirmed by real incident (2026-08-21, bhome.shop): 10
    # is well below a typical php-fpm pool's pm.max_children, artificially
    # capping OLS at a fraction of the backend's real capacity while
    # Apache's proxy_fcgi had no such cap.
    # NOT a generous fixed ceiling either (100 was tried, then reverted
    # 2026-08-22 after a real OOM crash on this same VPS): a maxConns well
    # above pm.max_children lets far more concurrent requests reach
    # php-fpm's queue than a small VPS's RAM can safely support once they
    # all get serviced -- "excess connections just queue" is true at the
    # php-fpm level, but does nothing to bound how much memory is in play
    # while they do. Match the REAL pool size (via
    # Parser::find_php_fpm_max_children), same ceiling Apache effectively
    # had -- no more, no less. Fallback 20 only if the pool file couldn't
    # be found (should not normally happen).
    my $max_children = $d->{php_max_children} || 20;
    push @out, "  maxConns                $max_children";
    # FastCGI connections must NOT be persistent. Each OLS httpd worker
    # (8 with the default httpdWorkers) keeps up to maxConns idle FastCGI
    # connections open, and every open connection pins a php-fpm child
    # (even while idle, the child stays attached to that FastCGI socket
    # instead of returning to the idle pool). With 8 workers x maxConns
    # (== pm.max_children) slots, a handful of workers quickly park all of
    # the pool's children; a dynamic request landing on a worker without a
    # free connection then waits until OLS' initTimeout (60s) and dies as
    # "ExtConn timed out while processing" / HTTP 500 / 503, while cached
    # and static requests on the same worker still succeed. Confirmed
    # 2026-12-21 on approdo.gr (WordPress Site Editor POSTs timing out at
    # 60s) and earlier as a one-off on svourakiababy. persistConn 0 makes
    # OLS open a connection per request so FPM children are released back
    # to the pool. Keep this unconditional -- per-site exemptions are what
    # let the bug come back on every other vhost.
    push @out, "  persistConn             0";
    push @out, "  initTimeout             60";
    push @out, "  retryTimeout            0";
    push @out, "  respBuffer              0";
    push @out, "  autoStart               0";
    push @out, "}";
    push @out, "";

    push @out, "scriptHandler {";
    push @out, "  add                     fcgi:$extproc_name php";
    push @out, "}";
    push @out, "";

    if ($d->{error_log}) {
        push @out, "errorlog $d->{error_log} {";
        push @out, "  logLevel                WARN";
        push @out, "  useServer               0";
        push @out, "}";
        push @out, "";
    }
    if ($d->{access_log}) {
        push @out, "accessLog $d->{access_log} {";
        push @out, "  useServer               0";
        push @out, "}";
        push @out, "";
    }

    # Server-level default is enableCache 0 / enablePrivateCache 0 (OLS
    # ships with caching off by default). Override per-vhost so it's
    # always on regardless of server defaults, and regenerated on every
    # run rather than a one-off manual config edit. Communication with
    # the WP LiteSpeed Cache plugin (already active + configured on the
    # WP side, confirmed 2026-08-20) is via response headers + purge API,
    # not .htaccess -- nothing else in the translator needs to change.
    push @out, "module cache {";
    push @out, "  ls_enabled              1";
    push @out, "  enableCache             1";
    push @out, "  enablePrivateCache      1";
    push @out, "}";
    push @out, "";

    if ($d->{ssl}{enabled}) {
        push @out, "vhssl  {";
        push @out, "  keyFile                 $d->{ssl}{key}"   if $d->{ssl}{key};
        push @out, "  certFile                $d->{ssl}{cert}"  if $d->{ssl}{cert};
        push @out, "  certChain               1";
        push @out, "  CACertFile              $d->{ssl}{ca}"    if $d->{ssl}{ca};
        if (($d->{ssl}{protocol} // '') eq 'TLSv1.2+') {
            push @out, "  sslProtocol             " . SSL_PROTOCOL_TLS12_PLUS;
        }
        push @out, "}";
        push @out, "";
    }

    return join("\n", @out) . "\n";
}

sub _suspended_vhconf {
    my ($d, $extra_headers) = @_;
    my $docroot = $d->{docroot};
    my ($apex, @aliases) = @{ $d->{server_names} };

    my $rel = $d->{suspended_target};
    $rel =~ s{^\Q$docroot\E/?}{};  # absolute filesystem path -> docroot-relative URL

    my @out;
    push @out, "# Domain suspended (Virtualmin AliasMatch state) -- serves";
    push @out, "# only the suspend page for every request, no PHP needed.";
    push @out, "docRoot                  $docroot";
    push @out, "vhDomain                  $apex" if $apex;
    push @out, "vhAliases                 " . join(' ', @aliases) if @aliases;
    push @out, "";
    push @out, "context / {";
    push @out, "  location                \$DOC_ROOT/";
    push @out, "  allowBrowse             1";
    if (@$extra_headers) {
        push @out, "  extraHeaders            <<<END_extraHeaders";
        for my $h (@$extra_headers) {
            push @out, "$h->{name}: $h->{value}";
        }
        push @out, "END_extraHeaders";
    }
    push @out, "  rewrite  {";
    push @out, "    enable                1";
    push @out, "    RewriteRule           .* /$rel [L]";
    push @out, "  }";
    push @out, "}";
    push @out, "";

    if ($d->{ssl}{enabled}) {
        push @out, "vhssl  {";
        push @out, "  keyFile                 $d->{ssl}{key}"   if $d->{ssl}{key};
        push @out, "  certFile                $d->{ssl}{cert}"  if $d->{ssl}{cert};
        push @out, "  certChain               1";
        push @out, "  CACertFile              $d->{ssl}{ca}"    if $d->{ssl}{ca};
        if (($d->{ssl}{protocol} // '') eq 'TLSv1.2+') {
            push @out, "  sslProtocol             " . SSL_PROTOCOL_TLS12_PLUS;
        }
        push @out, "}";
        push @out, "";
    }

    return join("\n", @out) . "\n";
}

sub rewrite_rule_lines {
    my (%args) = @_;
    my $hta = $args{htaccess};   # parsed .htaccess (Parser::parse_htaccess_rewrite)

    my @out;
    for my $rule (@{ $hta->{rules} }) {
        my $r = $rule;
        # Normalize a rule moved from .htaccess-scope to vhost-scope: an
        # unanchored ^index\.php$ style target needs an optional leading
        # slash once it's no longer relative to a per-directory .htaccess.
        $r =~ s{^(RewriteRule\s+)\^(?!/)}{$1^/?} if $r =~ /^RewriteRule\b/;
        push @out, $r;
    }
    return \@out;
}

# The one-time Include line + listener map entry that must exist in the
# server-level httpd_config.conf. Generated once for reference; actually
# splicing it into httpd_config.conf is a manual one-time step (see
# translate.pl --init), never done automatically on every sync.
sub listener_include_snippet {
    my (%args) = @_;
    my $vh_name = $args{vh_name};
    my $vh_conf_rel = $args{vh_conf_rel_path};
    my $secure = $args{secure};

    my @out;
    push @out, "virtualHost $vh_name {";
    push @out, "  vhRoot                  $vh_name/";
    push @out, "  configFile              $vh_conf_rel";
    push @out, "  allowSymbolLink         1";
    push @out, "  enableScript            1";
    push @out, "  restrained              0";
    push @out, "}";

    return join("\n", @out) . "\n";
}

1;
