package Virtualmin::OLSBridge::DirectiveMap;
# Human-readable + machine-checkable registry of Apache <-> OpenLiteSpeed
# directive coverage. This is deliberately data, not code: as the bridge
# is pointed at more sites/servers, extend @MAP rather than adding ad hoc
# conditionals in the Parser/Generator. Anything Parser.pm encounters that
# isn't accounted for here (or explicitly whitelisted as inert) ends up in
# the "unrecognized" safeguard list.
use strict;
use warnings;

our @MAP = (
    { apache => 'ServerName / ServerAlias',
      ols    => 'listener map entry + vhost domain/aliases',
      status => 'implemented' },

    { apache => 'DocumentRoot',
      ols    => 'docRoot',
      status => 'implemented' },

    { apache => 'SuexecUserGroup',
      ols    => '(no direct action needed)',
      status => 'implemented',
      note   => 'PHP already runs as the right uid/gid via the reused php-fpm pool, so OLS never needs its own suexec equivalent for this pilot' },

    { apache => 'ErrorLog / CustomLog',
      ols    => 'errorlog / accessLog (same file paths)',
      status => 'implemented' },

    { apache => 'ScriptAlias /cgi-bin/',
      ols    => 'context ... { type cgi }',
      status => 'partial',
      note   => 'generated but not exercised end-to-end in the pilot (only inert Virtualmin stub scripts present); see openlightspeed.txt' },

    { apache => 'DirectoryIndex',
      ols    => 'index { indexFiles ... }',
      status => 'implemented' },

    { apache => 'Options -Indexes',
      ols    => 'allowBrowse 0',
      status => 'implemented' },

    { apache => 'Options +SymLinksIfOwnerMatch',
      ols    => 'no per-vhost ownership-checked equivalent (only global on/off allowSymbolLink/checkSymbolLink)',
      status => 'gap',
      note   => 'see openlightspeed.txt' },

    { apache => 'Options +IncludesNOEXEC (SSI)',
      ols    => 'not evaluated',
      status => 'gap',
      note   => 'see openlightspeed.txt' },

    { apache => 'AllowOverride All ...',
      ols    => '(no direct OLS setting) — handled by us re-parsing .htaccess ourselves rather than enabling autoLoadHtaccess',
      status => 'implemented (by design substitution)' },

    { apache => 'Require all granted',
      ols    => '(default open; no explicit deny emitted)',
      status => 'implemented' },

    { apache => 'ProxyPass /.well-known !',
      ols    => '(skipped — inert Virtualmin boilerplate for a reverse-proxy feature that is not enabled)',
      status => 'implemented (intentional no-op)' },

    { apache => 'RemoveHandler .php*',
      ols    => '(no action needed — paired with the FilesMatch rule below, which is what actually matters)',
      status => 'implemented (intentional no-op)' },

    { apache => 'FilesMatch \.php$ + SetHandler proxy:unix:SOCK|fcgi://',
      ols    => 'extprocessor { type fcgi; address uds://SOCK; autoStart 0 } + scripthandler',
      status => 'implemented',
      note   => 'socket path re-extracted fresh every run, never hardcoded' },

    { apache => 'SSLEngine on',
      ols    => 'listener secure 1 + vhssl block present',
      status => 'implemented' },

    { apache => 'SSLCertificateFile / SSLCertificateKeyFile / SSLCACertificateFile',
      ols    => 'vhssl { certFile / keyFile / CACertFile }',
      status => 'implemented',
      note   => 'paths referenced directly, never copied, so Let\'s Encrypt renewal in place propagates automatically' },

    { apache => 'SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1',
      ols    => 'vhssl { sslProtocol ... } TLSv1.2+TLSv1.3 bitmask',
      status => 'implemented (this exact common pattern only)',
      note   => 'any other SSLProtocol value is flagged unrecognized rather than guessed' },

    { apache => '.htaccess: RewriteEngine On',
      ols    => 'rewrite { enable 1 }',
      status => 'implemented' },

    { apache => '.htaccess: RewriteCond / RewriteRule (incl. [E=...],[L] flags)',
      ols    => 'rewrite { RewriteFile <generated-rules-file> } — OLS parses this syntax natively',
      status => 'implemented' },

    { apache => '.htaccess: RewriteBase',
      ols    => 'dropped only when value is exactly "/" (a no-op under Apache too, for this ruleset)',
      status => 'implemented (conditionally)',
      note   => 'any other RewriteBase value refuses auto-translation and requires manual review' },

    { apache => '.htaccess: <IfModule mod_rewrite.c> wrapper',
      ols    => '(stripped entirely — our translator does the interpreting, not OLS, so the OLS <IfModule>-always-executes gotcha never applies)',
      status => 'implemented (intentional no-op)' },

    { apache => 'Multiple ScriptAlias lines (cgi-bin + e.g. awstats)',
      ols    => 'one context ... { type cgi } per ScriptAlias',
      status => 'implemented',
      note   => 'added 2026-08-20 (bhome.shop pilot) — first vhost only had one' },

    { apache => 'Vhost-level RewriteEngine/RewriteCond/RewriteRule (not in .htaccess) — e.g. HTTPS-enforce, www-canonicalize',
      ols    => 'top-level rewrite {} block (not inside any context, per OLS docs guidance for non-doc-root rules)',
      status => 'implemented',
      note   => 'added 2026-08-20 (bhome.shop pilot)' },

    { apache => 'RedirectMatch pattern target',
      ols    => 'translated to an equivalent RewriteRule pattern target [R] in the vhost-level rewrite block',
      status => 'implemented',
      note   => 'added 2026-08-20 (bhome.shop pilot) — only the 2-argument form (default temp redirect) is handled' },

    { apache => '<Files X> AuthType Basic; AuthUserFile PATH; require valid-user (e.g. awstats)',
      ols    => 'context required user *; authName; realm NAME + realm NAME { userDB { location PATH } } — reuses the existing htpasswd file directly',
      status => 'implemented (conditional)',
      note   => 'added 2026-08-20 (bhome.shop pilot) — ONLY when the Files pattern matches a known ScriptAlias target\'s basename (Apache <Files> matches by filename, not URL, so this is the only case we can safely map to a URL); anything else stays unrecognized rather than risk leaving something unauthenticated' },

    { apache => '.htaccess: AddType / ExpiresActive / ExpiresByType / AddOutputFilter(ByType) DEFLATE / FileETag / Header set,append Pragma,Cache-Control / Header unset Set-Cookie',
      ols    => '(skipped — redundant with OLS server-level defaults: mime.properties, expires{}, gzip/brotli compression, own ETag generation)',
      status => 'implemented (intentional no-op)',
      note   => 'added 2026-08-20 (bhome.shop pilot) — common "browser caching boilerplate" .htaccess block. One real difference: OLS server-level expires TTL (1 week) may be shorter than what some .htaccess ExpiresByType blocks request (e.g. 1 year) — accepted low-risk gap, see openlightspeed.txt' },

    { apache => '.htaccess: Header set NAME "VALUE" (real headers, e.g. Referrer-Policy — not the caching-hint names filtered out above)',
      ols    => "context / { extraHeaders <<<END ... END } — heredoc block, one 'Name: Value' line per header",
      status => 'implemented',
      note   => 'added 2026-08-20 (bhome.shop pilot)' },

    { apache => '(no Apache equivalent — OLS-native feature)',
      ols    => 'module cache { enableCache 1; enablePrivateCache 1 } — always emitted per-vhost',
      status => 'implemented',
      note   => 'server-level default is off (enableCache 0); overridden per-vhost so caching is always on regardless. Works with the WP LiteSpeed Cache plugin via response headers + purge API, no .htaccess involvement' },

    { apache => 'AliasMatch ^/.*$ TARGET (Virtualmin "domain suspended" state)',
      ols    => 'minimal vhconf: docRoot + vhssl only, top-level rewrite { RewriteRule .* /TARGET [L] } -- PHP/scriptHandler/cache entirely omitted',
      status => 'implemented',
      note   => 'added 2026-09-14 (shared.socialme.gr audit) -- 8/43 sites found in this state at audit time. Confirmed on a real example (nickystephans.com) that Apache keeps the FULL normal vhost config even while suspended (ScriptAlias, vhost RewriteRules, PHP handler) -- AliasMatch just always wins the URL-to-filename phase first. Also confirmed: a suspended domain\'s docroot can have NO .htaccess at all (translate.pl now tolerates a missing .htaccess as empty rather than failing)' },

    { apache => 'Plain Redirect PATH TARGET (mod_alias, not RedirectMatch) -- vhost-level and .htaccess',
      ols    => 'RewriteRule ^PATH(.*)$ TARGET$1 [R] -- preserves Apache\'s prefix-match + suffix-append semantics',
      status => 'implemented',
      note   => 'added 2026-09-14 -- found on nickystephans.com (mail autoconfig discovery). Deliberately NOT reusing the RedirectMatch translation as-is: plain Redirect is a literal path PREFIX match with the request suffix appended to the target, unlike RedirectMatch\'s pure regex substitution' },

    { apache => 'RedirectMatch STATUS PATTERN (status-only, no target -- e.g. the "5G blacklist" RedirectMatch 403 family)',
      ols    => 'RewriteRule PATTERN - [F] for 403, [G] for 410; any other status stays unrecognized rather than guessing a flag',
      status => 'implemented',
      note   => 'added 2026-09-14 -- vhost-level AND .htaccess-level, checked before the general pattern+target RedirectMatch form since both are syntactically "RedirectMatch <arg1> <arg2>"' },

    { apache => '.htaccess: <Files X> Order deny,allow / Deny from all / Require all denied (unconditional deny, e.g. All In One WP Security protecting .user.ini, wp-config.php, .htaccess, debug.log)',
      ols    => 'context /FILENAME { allowBrowse 0; accessControl { deny * } } -- one context per protected filename',
      status => 'implemented',
      note   => 'added 2026-09-14 -- distinct from the vhost-level Basic-auth <Files> pattern above. Real sites wrap both the modern (Require all denied) and legacy (Order+Deny from all) syntax in complementary <IfModule mod_authz_core.c>/<IfModule !mod_authz_core.c> guards; either form present is sufficient to recognize the deny-all intent. accessControl syntax not yet empirically verified against a live openlitespeed -t -- check before the first real site using this is migrated, see openlightspeed.txt' },

    { apache => '.htaccess: LimitRequestBody <bytes>',
      ols    => 'context / { maxReqBodySize <bytes> }',
      status => 'implemented',
      note   => 'added 2026-09-14 -- field name/placement not yet empirically verified (server-level maxReqBodySize is confirmed from httpd_config.conf\'s tuning{} block; this per-context form is not), check before first real use' },

    { apache => '.htaccess: DirectoryIndex / bare Options -Indexes (also stated in .htaccess, not just the vhost Directory block)',
      ols    => '(skipped -- redundant re-statement of the same value already translated from the vhost-level Directory block)',
      status => 'implemented (intentional no-op)',
      note   => 'added 2026-09-14' },

    { apache => '.htaccess: php_value (any setting, incl. Wordfence\'s auto_prepend_file WAF hook wrapped in <IfModule LiteSpeed>/<IfModule lsapi_module>)',
      ols    => '(skipped -- deliberately, not just redundant)',
      status => 'implemented (intentional no-op)',
      note   => 'added 2026-09-14 (thewod.gr audit) -- confirmed CURRENTLY DORMANT under this fleet\'s Apache+proxy_fcgi+PHP-FPM (neither "LiteSpeed" nor "lsapi_module" is an Apache module that actually loads here). Since our translator strips ALL <IfModule> wrappers and interprets on its own, honoring php_value here would risk *newly activating* a WAF/ini-override that has never actually run on a given site, as a side effect of migration -- preserved as inert to match current real behavior instead. A site that genuinely needs an ini override under OLS should get it via the php-fpm pool config, not silently via this translator' },

    { apache => '.htaccess: SetEnvIfNoCase User-Agent PATTERN VAR + <Limit .../<LimitExcept ...> Deny from env=VAR (bot-blocking, e.g. "5G blacklist" [USER AGENTS] section)',
      ols    => 'RewriteCond %{HTTP_USER_AGENT} (pattern1|pattern2|...) [NC] + RewriteRule .* - [F]',
      status => 'implemented',
      note   => 'added 2026-09-14 -- cross-referenced by env-var name (same approach as the Basic-auth <Files>+ScriptAlias pattern). An orphaned SetEnvIfNoCase with no consuming Deny rule is logged as a known_gap (already inert under Apache too) rather than silently vanishing or blocking translation. <Limit>/<LimitExcept> tag matching is case-insensitive (the "5G blacklist" plugin emits lowercase <limit>)' },

    { apache => '.htaccess: AddCharset / AddDefaultCharset / AddEncoding / ExpiresDefault / SetOutputFilter DEFLATE / RequestHeader append Accept-Encoding ... / SetEnvIfNoCase Request_URI|*Accept-Encoding (old-browser gzip-negotiation boilerplate) / ServerSignature Off / Header unset ETag',
      ols    => '(skipped -- same redundant-with-OLS-defaults category as the original AddType/Expires/DEFLATE/FileETag set)',
      status => 'implemented (intentional no-op)',
      note   => 'added 2026-09-14 (43-site shared.socialme.gr audit)' },
);

# Patterns found during the 2026-09-14 audit but NOT yet implemented --
# deliberately out of the approved scope for that pass (single-site
# idiosyncrasies rather than patterns recurring across the audited 43
# sites), tracked in openlightspeed.txt for a future extension:
#  - Multi-line Apache directives using trailing "\" continuation (e.g. a
#    classic mod_mime/mod_deflate AddOutputFilterByType block spanning
#    many lines) -- the current line-by-line _lines() splitter does not
#    rejoin continuation lines, so each fragment is flagged unrecognized
#    individually rather than parsed as one directive. Safe failure mode
#    (blocks translation, doesn't misparse), but ergonomically bad.
#  - Per-FilesMatch CORS/cache headers from caching plugins other than the
#    already-handled ones (found on thewod.gr, WP Rocket-authored: SetEnvIf
#    Origin + Header set Access-Control-Allow-Origin, Header unset
#    Pragma/Last-Modified inside <FilesMatch>) -- narrower in scope than
#    the "known inert" caching-boilerplate set already handled, would need
#    its own recognized pattern if/when a real migration needs it.

1;

1;
