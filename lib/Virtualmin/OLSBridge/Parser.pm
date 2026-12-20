package Virtualmin::OLSBridge::Parser;
# Reads the REAL Apache vhost conf + REAL .htaccess that Virtualmin already
# manages (source of truth, never duplicated) and extracts a structured
# domain description. Regex/block based on purpose: Virtualmin emits a
# fixed, machine-generated template for a given feature combination, so a
# full Apache-grammar parser would be over-engineering for what actually
# needs handling here. Anything encountered that isn't recognized is
# collected in unrecognized_directives rather than silently dropped, so the
# caller can refuse to reload on an unmapped change (see translate.pl).
use strict;
use warnings;

sub parse_vhost_conf {
    my ($content) = @_;

    my %result = (
        server_names         => [],
        docroot              => undef,
        suexec               => undef,
        error_log            => undef,
        access_log           => undef,
        cgi_aliases          => [],
        directory_index      => undef,
        php_socket           => undef,
        php_fcgid            => 0,
        ssl                  => {},
        blocks               => [],
        vhost_rewrite_rules  => [],   # vhost-level (not .htaccess) rewrite, e.g. HTTPS/www redirects
        protected_files      => [],   # <Files X> AuthType Basic ... </Files>
        suspended_target     => undef, # Virtualmin "domain suspended" AliasMatch, see 2026-09 audit
        unrecognized         => [],
        known_gaps           => [],
    );
    my %seen_rewrite_rule;

    my $found_any_vhost = 0;
    while ($content =~ m{<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>}sg) {
        $found_any_vhost = 1;
        my ($addr, $body) = ($1, $2);
        my $secure = ($addr =~ /:443\b/) ? 1 : 0;
        push @{ $result{blocks} }, { addr => $addr, secure => $secure };

        # Pull out <Directory>...</Directory> blocks so they don't get
        # mis-parsed as top-level directives, then look only for the
        # specific options we know how to map.
        while ($body =~ s{<Directory\s+([^>]+)>(.*?)</Directory>}{}s) {
            my ($path, $dbody) = ($1, $2);
            for my $line (_lines($dbody)) {
                if    ($line =~ /^Options\s+/)        { _check_options_gap($line, \%result) }
                elsif ($line =~ /^Require\s+all\s+granted\s*$/) { }
                elsif ($line =~ /^AllowOverride\s+/)  { }
                # Virtualmin's mod_fcgid PHP mode (the default template on
                # some hosts) emits these inside <Directory>. OLS runs PHP
                # via its own server-level lsphp handler, so they need no
                # per-directory translation -- but per-domain PHP version
                # selection is lost, so record it as a known gap.
                elsif ($line =~ /^AddType\s+application\/x-httpd-php\b/) { $result{php_fcgid} = 1 }
                elsif ($line =~ /^AddHandler\s+fcgid-script\b/) { $result{php_fcgid} = 1 }
                elsif ($line =~ /^FCGIWrapper\s+/) { $result{php_fcgid} = 1 }
                elsif ($line =~ /^Fcgid\w*\s+/) { }
                elsif ($line =~ /^AddType\s+/) { }   # MIME mapping, inert under OLS
                else {
                    push @{ $result{unrecognized} }, "Directory $path: $line";
                }
            }
        }

        # Pull out <FilesMatch>...</FilesMatch> blocks — this is where the
        # PHP-FPM socket path lives.
        while ($body =~ s{<FilesMatch\s+([^>]+)>(.*?)</FilesMatch>}{}s) {
            my ($pattern, $fbody) = ($1, $2);
            for my $line (_lines($fbody)) {
                if ($line =~ m{^SetHandler\s+proxy:unix:(\S+?)\|fcgi://}) {
                    $result{php_socket} = $1;
                } else {
                    push @{ $result{unrecognized} }, "FilesMatch $pattern: $line";
                }
            }
        }

        # Pull out <Files X>...</Files> blocks. Only the common
        # AuthType-Basic-protected-file pattern (e.g. awstats) is
        # translated; anything else inside stays unrecognized rather than
        # being silently dropped -- an auth gap is a security-relevant
        # gap, not a cosmetic one.
        while ($body =~ s{<Files\s+([^>]+)>(.*?)</Files>}{}s) {
            my ($pattern, $fbody) = ($1, $2);
            my %f;
            my @unknown;
            for my $line (_lines($fbody)) {
                if    ($line =~ /^AuthName\s+"?([^"]+)"?\s*$/) { $f{authname} = $1 }
                elsif ($line =~ /^AuthType\s+Basic\s*$/i)      { $f{authtype} = 'Basic' }
                elsif ($line =~ /^AuthUserFile\s+(\S+)/)       { $f{authuserfile} = $1 }
                elsif ($line =~ /^require\s+valid-user\s*$/i)  { $f{require_valid_user} = 1 }
                else { push @unknown, $line }
            }
            if (@unknown || !$f{authtype} || !$f{authuserfile} || !$f{require_valid_user}) {
                push @{ $result{unrecognized} },
                    "Files $pattern: " . (@unknown ? join('; ', @unknown) : 'incomplete Basic-auth block');
            } else {
                push @{ $result{protected_files} }, {
                    pattern      => $pattern,
                    authname     => $f{authname} // $pattern,
                    authuserfile => $f{authuserfile},
                };
            }
        }

        for my $line (_lines($body)) {
            if ($line =~ /^ServerName\s+(\S+)/) {
                unshift @{ $result{server_names} }, $1;
            }
            elsif ($line =~ /^ServerAlias\s+(.+)/) {
                push @{ $result{server_names} }, split(/\s+/, $1);
            }
            elsif ($line =~ /^DocumentRoot\s+(\S+)/) {
                $result{docroot} = $1;
            }
            elsif ($line =~ /^SuexecUserGroup\s+"?#(\d+)"?\s+"?#(\d+)"?/) {
                $result{suexec} = { uid => $1, gid => $2 };
            }
            elsif ($line =~ /^ErrorLog\s+(\S+)/) {
                $result{error_log} = $1;
            }
            elsif ($line =~ /^CustomLog\s+(\S+)\s+\S+/) {
                $result{access_log} = $1;
            }
            elsif ($line =~ m{^ScriptAlias\s+(\S+)\s+(\S+)}) {
                # Multiple ScriptAlias lines are common (cgi-bin + awstats,
                # AutoDiscover.xml case-variants, etc.) -- collect all of
                # them, not just the last one seen.
                my ($url, $path) = ($1, $2);
                push @{ $result{cgi_aliases} }, { url => $url, path => $path }
                    unless grep { $_->{url} eq $url } @{ $result{cgi_aliases} };
            }
            elsif ($line =~ /^DirectoryIndex\s+(.+)/) {
                $result{directory_index} = [ split /\s+/, $1 ];
            }
            elsif ($line =~ m{^ProxyPass\s+/\.well-known\s+!\s*$}) {
                # inert Virtualmin boilerplate for a reverse-proxy feature
                # that isn't enabled — intentionally not translated.
            }
            elsif ($line =~ /^RemoveHandler\b/) {
                # paired with the FilesMatch handler above; no separate
                # action needed on the OLS side.
            }
            # mod_fcgid PHP mode (top-level boilerplate). Handled by OLS's
            # server-level lsphp handler; see the Directory block above.
            elsif ($line =~ /^AddHandler\s+fcgid-script\b/) { $result{php_fcgid} = 1 }
            elsif ($line =~ /^FCGIWrapper\s+/) { $result{php_fcgid} = 1 }
            elsif ($line =~ /^Fcgid\w*\s+/) { }
            elsif ($line =~ /^SSLEngine\s+on\s*$/i) {
                $result{ssl}{enabled} = 1;
            }
            elsif ($line =~ /^SSLCertificateFile\s+(\S+)/) {
                $result{ssl}{cert} = $1;
            }
            elsif ($line =~ /^SSLCertificateKeyFile\s+(\S+)/) {
                $result{ssl}{key} = $1;
            }
            elsif ($line =~ /^SSLCACertificateFile\s+(\S+)/) {
                $result{ssl}{ca} = $1;
            }
            elsif ($line =~ /^SSLProtocol\s+all\s+-SSLv2\s+-SSLv3\s+-TLSv1\s+-TLSv1\.1\s*$/) {
                $result{ssl}{protocol} = 'TLSv1.2+';
            }
            elsif ($line =~ /^SSLProtocol\b/) {
                push @{ $result{unrecognized} }, "SSLProtocol (unrecognized pattern): $line";
            }
            # --- Virtualmin "domain suspended" state (audit 2026-09-14,
            # shared.socialme.gr: 8/43 sites currently in this state).
            # AliasMatch wins Apache's URL-to-filename translation phase
            # ahead of everything else in the vhost (including any
            # RewriteRule/PHP handling that may still textually follow
            # it) -- confirmed on a real example (nickystephans.com) that
            # keeps its FULL normal vhost config (ScriptAlias, vhost-level
            # webmail/admin RewriteRules, FilesMatch+PHP) *and* this
            # AliasMatch appended at the end: every request still only
            # ever sees the suspend page. We replicate the same "always
            # wins" intent via a [L]-flagged vhost-level rewrite emitted
            # FIRST (see Generator.pm), rather than trying to exactly
            # reproduce Apache's phase-ordering edge cases.
            elsif ($line =~ m{^AliasMatch\s+\^/\.\*\$\s+(\S+)\s*$}) {
                $result{suspended_target} = $1;
            }
            elsif ($line =~ /^RewriteEngine\s+on\s*$/i) {
                # implied by emitting the vhost-level rewrite block once
                # any rule below is present; nothing to record per se.
            }
            elsif ($line =~ /^Rewrite(?:Cond|Rule)\b/) {
                push @{ $result{vhost_rewrite_rules} }, $line
                    unless $seen_rewrite_rule{$line}++;
            }
            # RedirectMatch STATUS PATTERN (no target -- a pure block/deny
            # rule, e.g. the "5G blacklist" `RedirectMatch 403 pattern`
            # family, audit 2026-09-14). Checked BEFORE the general
            # pattern+target form below since both are syntactically
            # "RedirectMatch <arg1> <arg2>".
            elsif ($line =~ /^RedirectMatch\s+(\d{3})\s+(\S+)\s*$/) {
                my ($status, $pattern) = ($1, $2);
                my $flag = $status == 403 ? 'F' : $status == 410 ? 'G' : undef;
                if ($flag) {
                    my $rule = "RewriteRule $pattern - [$flag]";
                    push @{ $result{vhost_rewrite_rules} }, $rule
                        unless $seen_rewrite_rule{$rule}++;
                } else {
                    push @{ $result{unrecognized} }, "RedirectMatch (unsupported status $status): $line";
                }
            }
            elsif ($line =~ /^RedirectMatch\s+(\S+)\s+(\S+)\s*$/) {
                # Direct, well-documented equivalent: RewriteRule with the
                # same pattern/target and Apache's own default redirect
                # flag semantics ([R] = temporary redirect, same default
                # as RedirectMatch's).
                my $rule = "RewriteRule $1 $2 [R]";
                push @{ $result{vhost_rewrite_rules} }, $rule
                    unless $seen_rewrite_rule{$rule}++;
            }
            # Plain `Redirect path target` (mod_alias, NOT RedirectMatch):
            # audit 2026-09-14 found this used for mail-autoconfig
            # discovery (nickystephans.com). Unlike RedirectMatch, `path`
            # is a literal PREFIX (not a regex) and Apache appends any
            # trailing suffix of the request onto `target` -- replicate
            # both properties rather than reusing the RedirectMatch
            # translation as-is.
            elsif ($line =~ m{^Redirect\s+(?:\d{3}\s+)?(/\S*)\s+(\S+)\s*$}) {
                my ($path, $target) = ($1, $2);
                my $rule = "RewriteRule ^" . quotemeta($path) . "(.*)\$ $target\$1 [R]";
                push @{ $result{vhost_rewrite_rules} }, $rule
                    unless $seen_rewrite_rule{$rule}++;
            }
            else {
                push @{ $result{unrecognized} }, $line;
            }
        }
    }

    die "No <VirtualHost> blocks found in vhost conf\n" unless $found_any_vhost;

    # de-duplicate server_names while preserving order (apex first)
    my %seen;
    $result{server_names} = [ grep { !$seen{$_}++ } @{ $result{server_names} } ];

    # Cross-reference protected_files (from <Files X> Basic-auth blocks)
    # against cgi_aliases: Apache's <Files> matches by filename, not URL,
    # so we can only safely know WHICH URL to protect when a ScriptAlias
    # target's basename matches the Files pattern exactly (the common
    # awstats-style case). Attach the auth requirement directly onto that
    # cgi_alias entry. Anything that doesn't cross-reference is a real
    # gap -- flagged as unrecognized rather than left silently
    # unauthenticated.
    for my $pf (@{ $result{protected_files} }) {
        my ($matched) = grep {
            (($_->{path} =~ m{([^/]+)$})[0] // '') eq $pf->{pattern}
        } @{ $result{cgi_aliases} };
        if ($matched) {
            $matched->{auth} = $pf;
        } else {
            push @{ $result{unrecognized} },
                "Files $pf->{pattern}: no matching ScriptAlias target found -- cannot safely map Basic-auth to a URL";
        }
    }

    if ($result{php_fcgid} && !$result{php_socket}) {
        push @{ $result{known_gaps} },
            'mod_fcgid PHP mode: served via the OLS server-level lsphp handler (per-domain PHP version not preserved; use Virtualmin fpm mode for exact parity)';
    }

    return \%result;
}

sub _check_options_gap {
    my ($line, $result) = @_;
    if ($line =~ /SymLinksIfOwnerMatch/) {
        push @{ $result->{known_gaps} }, 'SymLinksIfOwnerMatch (see openlightspeed.txt)';
    }
    if ($line =~ /IncludesNOEXEC/) {
        push @{ $result->{known_gaps} }, 'IncludesNOEXEC / SSI (see openlightspeed.txt)';
    }
    # -Indexes / +Indexes is the one Options flag we do act on, handled by
    # the generator directly from directory_index/allowBrowse defaults.
    # +ExecCGI is implied by any ScriptAlias/cgi context we already emit;
    # no separate action needed.
}

sub parse_htaccess_rewrite {
    my ($content) = @_;

    my %result = (
        rules              => [],
        rewrite_base       => undef,
        extra_headers      => [],   # top-level Header set X "Y" -- real headers, not caching hints
        denied_files       => [],   # <Files X> unconditional deny (e.g. .user.ini, wp-config.php)
        limit_request_body => undef,
        known_gaps         => [],
        unrecognized       => [],
    );

    # --- Pre-pass: collect SetEnvIfNoCase User-Agent ... VARNAME lines
    # (bot-blocking, e.g. the "5G blacklist" [USER AGENTS] section) BEFORE
    # stripping <Limit>/<LimitExcept> blocks below, so those blocks' `Deny
    # from env=VARNAME` lines can be cross-referenced against a complete
    # picture -- same cross-reference-by-name approach already used for
    # <Files>+ScriptAlias (Basic auth). Deliberately narrow match
    # (User-Agent specifically) so it never collides with the unrelated
    # gzip-negotiation SetEnvIfNoCase family (Request_URI / Accept-Encoding
    # based), which is handled purely as known-inert below.
    my %ua_patterns_by_var;
    while ($content =~ /^\s*SetEnvIfNoCase\s+User-Agent\s+(\S+)\s+(\w+)\s*$/mg) {
        push @{ $ua_patterns_by_var{$2} }, $1;
    }

    # Strip <Limit ...>/<LimitExcept ...> blocks and translate the
    # cross-referenced ones into an equivalent rewrite-based block.
    # Anything that doesn't cleanly cross-reference (unknown env var, or
    # unexpected content beyond the Order/Allow/Deny-from-env boilerplate)
    # is flagged unrecognized rather than silently dropped -- this is
    # access-control, a security-relevant gap.
    for my $tag (qw(Limit LimitExcept)) {
        while ($content =~ s{<$tag\s+[^>]*>(.*?)</$tag>}{}si) {
            my $lbody = $1;
            my ($env_var) = ($lbody =~ /^\s*Deny\s+from\s+env=(\w+)\s*$/m);
            my @unknown;
            for my $line (_lines($lbody)) {
                next if $line =~ /^Order\s+/i;
                next if $line =~ /^Allow\s+from\s+all\s*$/i;
                next if $line =~ /^Deny\s+from\s+env=\w+\s*$/i;
                push @unknown, $line;
            }
            if (@unknown) {
                push @{ $result{unrecognized} }, "$tag: " . join('; ', @unknown);
            } elsif (!$env_var) {
                push @{ $result{unrecognized} }, "$tag: no Deny from env=VAR found";
            } elsif (!$ua_patterns_by_var{$env_var}) {
                push @{ $result{unrecognized} },
                    "$tag: Deny from env=$env_var has no matching SetEnvIfNoCase User-Agent";
            } else {
                my $alt = join('|', @{ $ua_patterns_by_var{$env_var} });
                push @{ $result{rules} }, "RewriteCond %{HTTP_USER_AGENT} ($alt) [NC]";
                push @{ $result{rules} }, "RewriteRule .* - [F]";
                delete $ua_patterns_by_var{$env_var}; # mark consumed
            }
        }
    }
    # Any SetEnvIfNoCase User-Agent block left un-consumed above has no
    # Limit/LimitExcept actually denying on it -- exactly as inert under
    # real Apache as it will be here, but noted for visibility rather than
    # silently vanishing.
    if (%ua_patterns_by_var) {
        push @{ $result{known_gaps} },
            'SetEnvIfNoCase User-Agent var(s) with no consuming Deny rule (already inert under Apache too): '
            . join(', ', sort keys %ua_patterns_by_var);
    }

    # Strip <Files X>...</Files> blocks (.htaccess-level -- distinct from
    # parse_vhost_conf's vhost-level <Files> handling, which is the
    # Basic-auth pattern). Audit 2026-09-14: the "All In One WP Security"
    # plugin wraps this in complementary <IfModule mod_authz_core.c>
    # (modern `Require all denied`) / <IfModule !mod_authz_core.c>
    # (legacy `Order deny,allow` + `Deny from all`) guards -- only ONE
    # half is ever actually active on a given Apache version, but since
    # both express the identical "deny everyone" intent, either being
    # present is sufficient to recognize the whole block as an
    # unconditional deny. Security-critical (protects wp-config.php,
    # .htaccess, .user.ini, debug.log on real sites) -- anything that
    # doesn't cleanly match this exact shape is flagged unrecognized, not
    # silently dropped.
    while ($content =~ s{<Files\s+"?([^">]+)"?>(.*?)</Files>}{}s) {
        my ($pattern, $fbody) = ($1, $2);
        my $saw_deny_all = 0;
        my @unknown;
        for my $line (_lines($fbody)) {
            next if $line =~ m{^</?IfModule\b}i;
            if    ($line =~ /^Require\s+all\s+denied\s*$/i) { $saw_deny_all = 1 }
            elsif ($line =~ /^Order\s+deny,\s*allow\s*$/i)  { }
            elsif ($line =~ /^Deny\s+from\s+all\s*$/i)      { $saw_deny_all = 1 }
            else { push @unknown, $line }
        }
        if (@unknown) {
            push @{ $result{unrecognized} }, "Files $pattern: " . join('; ', @unknown);
        } elsif (!$saw_deny_all) {
            push @{ $result{unrecognized} }, "Files $pattern: no deny-all directive found";
        } else {
            push @{ $result{denied_files} }, $pattern;
        }
    }

    # Strip <FilesMatch>...</FilesMatch> wrappers (common
    # browser-caching-headers boilerplate, confirmed 2026-08-20 on
    # bhome.shop). Only the well-known inert categories are recognized
    # inside them -- kept conservative on purpose, see
    # _is_known_inert_htaccess_line: we do NOT hoist arbitrary Header
    # directives out of a FilesMatch scope to vhost-global scope, since
    # that would broaden their effect beyond what Apache actually did.
    while ($content =~ s{<FilesMatch\s+([^>]+)>(.*?)</FilesMatch>}{}s) {
        my ($pattern, $fbody) = ($1, $2);
        for my $line (_lines($fbody)) {
            next if $line =~ m{^</?IfModule\b}i;   # our translator interprets, not OLS
            next if _is_known_inert_htaccess_line($line);
            push @{ $result{unrecognized} }, "FilesMatch $pattern: $line";
        }
    }

    for my $line (_lines($content)) {
        next if $line =~ m{^</?IfModule\b}i;          # our own translator interprets, not OLS
        next if $line =~ /^RewriteEngine\s+On\s*$/i;   # implied by emitting rewrite{enable 1}
        # WP LiteSpeed Cache plugin writes these Apache-style cache hints
        # into .htaccess (confirmed 2026-08-20). Our caching is done via
        # the OLS-native `module cache {}` block instead (see
        # Generator::vhconf), which the plugin's own response
        # headers/purge API talk to directly -- these lines are inert
        # under our design, not something to translate.
        next if $line =~ /^CacheLookup\s+/i;
        next if $line =~ /^CacheKeyModify\s+/i;
        # Consumed above (either translated into $result{rules} already,
        # or logged as an orphaned known_gap) -- never fall through to
        # unrecognized.
        next if $line =~ /^SetEnvIfNoCase\s+User-Agent\s+/i;
        next if _is_known_inert_htaccess_line($line);
        # LiteSpeed's noabort environment flag keeps background work running
        # after a client disconnects. Preserve it as an OLS rewrite env flag.
        if ($line =~ /^SetEnv\s+noabort\s+1\s*$/i) {
            push @{ $result{rules} }, 'RewriteRule .* - [E=noabort:1]';
            next;
        }
        if ($line =~ /^RewriteBase\s+(\S+)/) {
            $result{rewrite_base} = $1;
            next;
        }
        if ($line =~ /^Rewrite(Cond|Rule)\b/) {
            push @{ $result{rules} }, $line;
            next;
        }
        if ($line =~ /^LimitRequestBody\s+(\d+)\s*$/) {
            $result{limit_request_body} = $1;
            next;
        }
        # RedirectMatch / Redirect can appear in .htaccess too, same two
        # forms as the vhost-level handling in parse_vhost_conf (status-only
        # block form checked first, since both share the same 2-token
        # shape) -- e.g. the "5G blacklist" [REQUEST STRINGS] section.
        if ($line =~ /^RedirectMatch\s+(\d{3})\s+(\S+)\s*$/) {
            my ($status, $pattern) = ($1, $2);
            my $flag = $status == 403 ? 'F' : $status == 410 ? 'G' : undef;
            if ($flag) {
                push @{ $result{rules} }, "RewriteRule $pattern - [$flag]";
            } else {
                push @{ $result{unrecognized} }, "RedirectMatch (unsupported status $status): $line";
            }
            next;
        }
        if ($line =~ /^RedirectMatch\s+(\S+)\s+(\S+)\s*$/) {
            push @{ $result{rules} }, "RewriteRule $1 $2 [R]";
            next;
        }
        if ($line =~ m{^Redirect\s+(?:\d{3}\s+)?(/\S*)\s+(\S+)\s*$}) {
            my ($path, $target) = ($1, $2);
            push @{ $result{rules} }, "RewriteRule ^" . quotemeta($path) . "(.*)\$ $target\$1 [R]";
            next;
        }
        # A real (non-caching-hint) header, e.g. Referrer-Policy,
        # X-Frame-Options, CSP -- translated to the vhost's extraHeaders,
        # unlike the Pragma/Cache-Control/Set-Cookie hints filtered out
        # above by _is_known_inert_htaccess_line.
        if ($line =~ /^Header\s+set\s+(\S+)\s+"([^"]*)"\s*$/) {
            push @{ $result{extra_headers} }, { name => $1, value => $2 };
            next;
        }
        push @{ $result{unrecognized} }, $line;
    }

    return \%result;
}

# Directives that are functionally redundant under our OLS setup and
# therefore safe to silently skip rather than translate line-by-line:
#  - AddType: OLS's own conf/mime.properties already has standard MIME
#    mappings for every common extension; these Apache AddType lines are
#    defensive/legacy boilerplate.
#  - AddCharset/AddDefaultCharset/AddEncoding: same MIME/charset
#    boilerplate category as AddType (audit 2026-09-14: near-universal
#    across shared.socialme.gr sites).
#  - ExpiresActive/ExpiresByType/ExpiresDefault: OLS's server-level
#    `expires {}` block (see httpd_config.conf) already sets
#    browser-caching headers site-wide; the TTL value may differ from
#    what .htaccess specifies (confirmed: server default is 1 week, some
#    .htaccess blocks ask for 1 year) -- accepted as a low-risk,
#    documented gap rather than mechanically translating potentially
#    100+ per-mime-type lines, see openlightspeed.txt.
#  - AddOutputFilter(ByType) DEFLATE, SetOutputFilter DEFLATE,
#    RequestHeader append Accept-Encoding ... env=..., the matching
#    SetEnvIfNoCase .../HAVE_Accept-Encoding and
#    .../Request_URI \.html_gzip$ pairs: OLS has its own gzip/brotli
#    compression enabled by default (confirmed via `enableGzipCompress`/
#    `enableBrCompress` at server level, and Content-Encoding: gzip
#    observed in practice) -- this whole "old-browser gzip negotiation"
#    boilerplate family (audit 2026-09-14) is redundant under OLS.
#  - FileETag: OLS generates its own ETags by default (`fileETag`
#    server-level tuning setting) -- redundant.
#  - Header set/append Pragma|Cache-Control|Expires, Header set Connection,
#    Header unset Set-Cookie: caching micro-optimizations layered on top of
#    the Expires policy above, not core functionality -- accepted gap.
#    Connection is a hop-by-hop header OLS manages itself (and is a no-op
#    under HTTP/2). Confirmed 2026-12-20 on h2oworld.gr (WpFastestCache
#    boilerplate inside <FilesMatch>).
#  - ServerSignature Off: cosmetic (hides Apache version on generated
#    error pages) -- OLS doesn't show Apache-style signatures regardless.
#  - DirectoryIndex / bare `Options -Indexes` when they ALSO appear in
#    .htaccess (not just the vhost Directory block, where they're already
#    translated): redundant re-statement of the same value seen at vhost
#    level, safe to skip rather than track a second override path.
#  - php_value (any setting, not just auto_prepend_file): confirmed
#    2026-09-14 (thewod.gr's Wordfence WAF auto_prepend_file, wrapped in
#    <IfModule LiteSpeed>/<IfModule lsapi_module> -- neither module is
#    actually loaded under this fleet's Apache+proxy_fcgi+PHP-FPM setup,
#    so the directive is CURRENTLY DORMANT there). Since our translator
#    strips ALL <IfModule> wrappers and interprets on its own, blindly
#    honoring php_value here would risk *newly activating* something
#    that's never actually run on a given site (a WAF, an ini override)
#    as a side effect of migration -- deliberately preserved as inert
#    instead. A site that genuinely needs an ini override under OLS
#    should get it via the php-fpm pool's own config, not silently via
#    this translator.
sub _is_known_inert_htaccess_line {
    my ($line) = @_;
    return 1 if $line =~ /^AddType\s+/i;
    return 1 if $line =~ /^AddCharset\s+/i;
    return 1 if $line =~ /^AddDefaultCharset\s+/i;
    return 1 if $line =~ /^AddEncoding\s+/i;
    return 1 if $line =~ /^ExpiresActive\s+/i;
    return 1 if $line =~ /^ExpiresByType\s+/i;
    return 1 if $line =~ /^ExpiresDefault\s+/i;
    return 1 if $line =~ /^AddOutputFilter(ByType)?\s+DEFLATE\b/i;
    return 1 if $line =~ /^SetOutputFilter\s+DEFLATE\s*$/i;
    return 1 if $line =~ /^RequestHeader\s+append\s+Accept-Encoding\b/i;
    return 1 if $line =~ /^SetEnvIfNoCase\s+(Request_URI|.*Accept-Encoding)\b/i;
    return 1 if $line =~ /^FileETag\s+/i;
    return 1 if $line =~ /^Header\s+(set|append)\s+(Pragma|Cache-Control|Expires|Cache-Tag|CDN-Cache-Control|X-SpeedyCache-Source|Surrogate-Control|X-LiteSpeed-Cache-Control|X-LiteSpeed-Tag)\b/i;
    return 1 if $line =~ /^Header\s+set\s+Connection\b/i;
    return 1 if $line =~ /^Header\s+unset\s+(Set-Cookie|ETag|Last-Modified|Pragma)\s*$/i;
    return 1 if $line =~ /^Header\s+append\s+Vary\s+Accept\b.*env=REDIRECT_/i;
    return 1 if $line =~ /^ServerSignature\s+/i;
    return 1 if $line =~ /^DirectoryIndex\s+/i;
    return 1 if $line =~ /^Options\s+-Indexes\s*$/i;
    return 1 if $line =~ /^php_value\s+/i;
    return 0;
}

# Looks up the real pm.max_children for the php-fpm pool backing
# $socket_path, by scanning /etc/php/*/fpm/pool.d/*.conf for the pool
# whose `listen` directive matches. Returns undef if not found (caller
# falls back to a safe default) -- confirmed necessary 2026-08-22
# (bhome.shop OOM incident): OLS's extprocessor `maxConns` must NOT
# exceed what the actual pool allows under real memory constraints. A
# generous/higher-than-necessary value was tried first and reverted --
# match the real pool size, don't guess.
sub find_php_fpm_max_children {
    my ($socket_path) = @_;
    for my $pool_conf (glob('/etc/php/*/fpm/pool.d/*.conf')) {
        open my $fh, '<', $pool_conf or next;
        local $/;
        my $content = <$fh>;
        close $fh;
        next unless $content =~ /^\s*listen\s*=\s*\Q$socket_path\E\s*$/m;
        if ($content =~ /^\s*pm\.max_children\s*=\s*(\d+)/m) {
            return $1;
        }
    }
    return undef;
}

sub _lines {
    my ($text) = @_;
    my @out;
    for my $line (split /\n/, $text) {
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '' || $line =~ /^#/;
        push @out, $line;
    }
    return @out;
}

1;
