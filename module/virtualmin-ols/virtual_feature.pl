# Virtualmin feature hooks for OpenLiteSpeed.
#
# Apache remains the source of truth: the existing ols-bridge translator reads
# the Virtualmin-managed Apache vhost and regenerates the OLS vhost. These
# hooks only keep the OLS side in sync with the Virtualmin lifecycle.
use strict;
use warnings;
our (%text, %config);
our ($module_name, $BRIDGE);

require 'virtualmin-ols-lib.pl';

sub _print
{
my ($msg) = @_;
if (defined &$virtual_server::second_print) {
	&$virtual_server::second_print($msg);
	}
else {
	print "$msg\n";
	}
}

sub feature_name
{
return "OpenLiteSpeed";
}

sub feature_label
{
my ($edit) = @_;
return $edit ? "OpenLiteSpeed bypass" : "OpenLiteSpeed";
}

sub feature_hlink
{
return "label";
}

sub feature_losing
{
return "the OpenLiteSpeed virtual host and its listener mapping";
}

sub feature_disname
{
return "the OpenLiteSpeed mapping (Apache is unaffected)";
}

sub feature_check
{
return "The ols-bridge command was not found (expected /usr/local/sbin/ols-bridge)"
	if (!-x $BRIDGE);
return "The OpenLiteSpeed installation was not found (expected /usr/local/lsws)"
	if (!-d "/usr/local/lsws");
return undef;
}

sub feature_depends
{
my ($d) = @_;
return "This domain must have a home directory"
	if (!$d->{'dir'} && !$d->{'parent'});
return undef;
}

sub feature_clash
{
return undef;
}

sub feature_suitable
{
my ($parentdom, $aliasdom, $subdom) = @_;
return $aliasdom || $subdom ? 0 : 1;
}

# In primary mode OLS is the web server that provides the website. In mirror
# mode Apache remains the canonical provider and this flag stays 0, so all of
# Virtualmin's normal web behaviour (SSL, logs, PHP, restart) keeps using Apache.
sub feature_provides_web
{
my ($d) = @_;
return &bridge_mode() eq "primary" ? 1 : 0;
}

sub feature_supports_sni
{
return 1;
}

sub feature_setup
{
my ($d) = @_;
&_print("Registering OpenLiteSpeed virtual host for $d->{'dom'} ..");
my ($rc, $out) = &run_bridge("add", $d->{'dom'}, "--yes");
if ($rc != 0) {
	&_print("OpenLiteSpeed setup failed: $out");
	die "OpenLiteSpeed setup failed\n";
	}
return 1;
}

sub feature_modify
{
my ($d, $old) = @_;
my ($rc, $out) = &run_bridge("sync", $d->{'dom'});
&_print("OpenLiteSpeed sync failed: $out"), die "OpenLiteSpeed sync failed\n"
	if ($rc != 0);
return 1;
}

sub feature_delete
{
my ($d) = @_;
my ($rc, $out) = &run_bridge("remove", $d->{'dom'}, "--yes");
&_print("OpenLiteSpeed removal failed: $out")
	if ($rc != 0);
return 1;
}

sub feature_disable
{
my ($d) = @_;
&run_bridge("disable", $d->{'dom'});
return 1;
}

sub feature_enable
{
my ($d) = @_;
&run_bridge("enable", $d->{'dom'});
return 1;
}

sub feature_validate
{
my ($d) = @_;
my ($rc, $out) = &run_bridge("validate", $d->{'dom'});
return $rc == 0 ? undef : $out;
}

sub feature_restart_web_command
{
my ($d) = @_;
return $BRIDGE." switch ols";
}

# Server Status integration (Virtualmin home / list-server-statuses).
# Returns a single hashref describing the OpenLiteSpeed service.
sub feature_startstop
{
my ($typestatus) = @_;
my $installed = -d "/usr/local/lsws";
my $out = $installed ? `systemctl is-active lsws 2>/dev/null` : "";
chomp($out);
my $up = ($out eq "active") ? 1 : 0;
my $name = "OpenLiteSpeed";
my @links = $installed ?
	({ 'link' => "/litespeed/", 'desc' => "Manage $name", 'manage' => 1 })
	: ();
return {
	'status'      => $installed ? $up : 0,
	'name'        => $name,
	'desc'        => $up ? "Stop $name" : "Start $name",
	'restartdesc' => "Restart $name",
	'longdesc'    => $up ? "Stop the OpenLiteSpeed web server"
			     : "Start the OpenLiteSpeed web server",
	'links'       => \@links,
	};
}

sub feature_start_service
{
my ($id) = @_;
my ($rc, $out) = &run_bridge("service", "start");
return undef if ($rc == 0);
my $msg = $out =~ /\S/ ? $out : "Failed to start OpenLiteSpeed (exit $rc)";
return $msg;
}

sub feature_stop_service
{
my ($id) = @_;
my ($rc, $out) = &run_bridge("service", "stop");
return undef if ($rc == 0);
my $msg = $out =~ /\S/ ? $out : "Failed to stop OpenLiteSpeed (exit $rc)";
return $msg;
}

1;
