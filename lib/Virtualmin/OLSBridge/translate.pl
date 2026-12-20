#!/usr/bin/perl
# Bridge/translator: reads Virtualmin's REAL Apache vhost conf + REAL
# .htaccess (source of truth, never duplicated) and regenerates the
# corresponding OpenLiteSpeed vhost config. Always a full, idempotent
# regenerate (never a diff/patch) -- see Generator.pm / Parser.pm for the
# actual mapping logic; this script is orchestration only:
#   parse -> safety gate (unrecognized directives block reload) ->
#   generate -> atomic write (skip if unchanged) -> advisory config test ->
#   optional graceful reload.
#
# A bad translate MUST NEVER touch the live, already-running OLS process --
# on any failure this exits non-zero and leaves the last-known-good config
# in place. The inotify watcher (ols-sync@<domain>.service) calls this on
# every change to the watched files; the healthcheck timer is the backstop
# for failures this script's own checks don't catch (see systemd/ols-healthcheck.sh).
use strict;
use warnings;
use FindBin qw($Bin);
use lib "$Bin/lib";
use Virtualmin::OLSBridge::Parser;
use Virtualmin::OLSBridge::Generator;
use Digest::MD5 qw(md5_hex);
use POSIX qw(strftime);
use Getopt::Long;
use File::Path qw(make_path);

my %opt = (
    domain        => undef,
    vh_name       => undef,
    apache_conf   => undef,
    htaccess      => undef,
    ols_root      => '/usr/local/lsws',
    log_file      => undef,
    fail_sentinel => undef,
    dry_run       => 0,
    reload        => 0,
);
GetOptions(
    'domain=s'      => \$opt{domain},
    'vh-name=s'     => \$opt{vh_name},
    'apache-conf=s' => \$opt{apache_conf},
    'htaccess=s'    => \$opt{htaccess},
    'ols-root=s'    => \$opt{ols_root},
    'log-file=s'    => \$opt{log_file},
    'fail-sentinel=s' => \$opt{fail_sentinel},
    'dry-run'       => \$opt{dry_run},
    'reload'        => \$opt{reload},
) or die "usage error\n";

for my $req (qw(domain vh_name apache_conf htaccess)) {
    die "missing required --$req (was hardcoded to ergastiri.gr in earlier pilot-only versions; now required for every domain)\n"
        unless defined $opt{$req};
}
$opt{log_file}      //= "/var/log/ols-sync/$opt{vh_name}.log";
$opt{fail_sentinel}  //= "/run/ols-sync/$opt{vh_name}.FAILED";

sub logmsg {
    my ($msg) = @_;
    my $ts = strftime('%Y-%m-%d %H:%M:%S', localtime);
    my $line = "[$ts] $msg\n";
    print $line;
    if (!$opt{dry_run}) {
        my $dir = $opt{log_file}; $dir =~ s{/[^/]+$}{};
        make_path($dir) unless -d $dir;
        if (open my $fh, '>>', $opt{log_file}) {
            print $fh $line;
            close $fh;
        }
    }
}

sub fail {
    my ($msg) = @_;
    logmsg("FAIL: $msg");
    unless ($opt{dry_run}) {
        my $dir = $opt{fail_sentinel}; $dir =~ s{/[^/]+$}{};
        make_path($dir) unless -d $dir;
        if (open my $fh, '>', $opt{fail_sentinel}) {
            print $fh "$msg\n";
            close $fh;
        }
    }
    exit 1;
}

sub clear_fail_sentinel {
    unlink $opt{fail_sentinel} if -e $opt{fail_sentinel};
}

sub slurp {
    my ($path) = @_;
    open my $fh, '<', $path or fail("cannot read $path: $!");
    local $/;
    my $content = <$fh>;
    close $fh;
    return $content;
}

sub atomic_write_if_changed {
    my ($path, $content) = @_;
    my $old = '';
    if (open my $fh, '<', $path) {
        local $/;
        $old = <$fh>;
        close $fh;
    }
    return 0 if md5_hex($old) eq md5_hex($content);

    my $dir = $path; $dir =~ s{/[^/]+$}{};
    make_path($dir) unless -d $dir;
    my $tmp = "$path.tmp.$$";
    open my $fh, '>', $tmp or fail("cannot write $tmp: $!");
    print $fh $content;
    close $fh;
    rename($tmp, $path) or fail("cannot rename $tmp -> $path: $!");
    return 1;
}

# --- read inputs (read-only, never written by this tool) ---
my $vhost_content    = slurp($opt{apache_conf});
my $htaccess_content = slurp($opt{htaccess});

# --- parse ---
my $vhost_data = eval { Virtualmin::OLSBridge::Parser::parse_vhost_conf($vhost_content) };
fail("vhost parse error: $@") if $@;

my $hta_data = eval { Virtualmin::OLSBridge::Parser::parse_htaccess_rewrite($htaccess_content) };
fail("htaccess parse error: $@") if $@;

if ($vhost_data->{php_socket}) {
    my $mc = Virtualmin::OLSBridge::Parser::find_php_fpm_max_children($vhost_data->{php_socket});
    if ($mc) {
        $vhost_data->{php_max_children} = $mc;
    } else {
        logmsg("WARNING: could not find pm.max_children for php-fpm socket $vhost_data->{php_socket} -- falling back to maxConns 20");
    }
}

# --- safety gate: any directive we don't recognize blocks the reload ---
my @unrec = (@{ $vhost_data->{unrecognized} }, @{ $hta_data->{unrecognized} });
if (@unrec) {
    fail("unrecognized directive(s), refusing to regenerate:\n  " . join("\n  ", @unrec));
}

if (defined $hta_data->{rewrite_base} && $hta_data->{rewrite_base} ne '/') {
    fail("RewriteBase '$hta_data->{rewrite_base}' is not the trivial '/' case -- manual review required, not auto-translated");
}

if (@{ $vhost_data->{known_gaps} }) {
    my %seen; my @uniq_gaps = grep { !$seen{$_}++ } @{ $vhost_data->{known_gaps} };
    logmsg("known, accepted gaps (see openlightspeed.txt): " . join('; ', @uniq_gaps));
}

# --- generate ---
my $vh_name = $opt{vh_name};
my $rewrite_lines = Virtualmin::OLSBridge::Generator::rewrite_rule_lines(htaccess => $hta_data);
my $vhconf_text = Virtualmin::OLSBridge::Generator::vhconf(
    data          => $vhost_data,
    rewrite_lines => $rewrite_lines,
    extra_headers => $hta_data->{extra_headers},
    vh_name       => $vh_name,
);

if ($opt{dry_run}) {
    print "===== $opt{ols_root}/conf/vhosts/$vh_name/vhconf.conf =====\n$vhconf_text\n";
    exit 0;
}

my $vhconf_path = "$opt{ols_root}/conf/vhosts/$vh_name/vhconf.conf";

my $changed = 0;
$changed = 1 if atomic_write_if_changed($vhconf_path, $vhconf_text);

if (!$changed) {
    clear_fail_sentinel();
    exit 0;   # quiet on no-op, avoid log spam from the watcher's debounce
}

logmsg("regenerated config for $opt{domain}");

# advisory-only: openlitespeed -t is lenient (unrecognized directives come
# back as WARN not ERROR, and exit code is not reliably tied to real
# failures -- confirmed empirically on 2026-08-20). Log it, but the real
# safety net is the unrecognized-directive gate above plus the healthcheck
# timer after reload, not this.
my $test_out = `$opt{ols_root}/bin/openlitespeed -t 2>&1`;
logmsg("openlitespeed -t output:\n$test_out");

clear_fail_sentinel();

if ($opt{reload}) {
    my $rc = system("$opt{ols_root}/bin/lswsctrl", "restart");
    if ($rc != 0) {
        fail("lswsctrl restart failed (rc=$rc)");
    }
    logmsg("lsws gracefully restarted");
}

exit 0;
