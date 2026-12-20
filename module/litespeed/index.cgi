#!/usr/bin/perl
# OpenLiteSpeed bridge status and controls.

use strict;
use warnings;
require './litespeed-lib.pl';
our (%text, %module_info, %config, %access, %in, $module_name, $BRIDGE);

&ui_print_header("OpenLiteSpeed", $module_info{'desc'}, "", undef, 1, 1);

my ($mode, $lsws, $apache2, $domains) = &bridge_status();
if (!defined($mode)) {
	&ui_print_endpage("<p>Could not run the ols-bridge command at ".
			  "<tt>$BRIDGE</tt>.</p>");
	}

sub badge
{
my ($v) = @_;
my $ok = ($v eq "active") || ($v eq "primary") || ($v eq "mirror");
my $color = $ok ? "#2e7d32" : "#c62828";
return "<b style=\"color:$color\">".&html_escape($v)."</b>";
}

print "<h3>Services</h3>\n";
print "<table class=\"table\" width=\"60%\">\n";
print "<tr><td>Mode</td><td>".&badge($mode)."</td></tr>\n";
print "<tr><td>OpenLiteSpeed (lsws)</td><td>".&badge($lsws)."</td></tr>\n";
print "<tr><td>Apache (apache2)</td><td>".&badge($apache2)."</td></tr>\n";
print "</table>\n";

my $running = ($lsws eq "active");
print "<p>";
if ($running) {
	print &action_link("service_stop", "Stop OpenLiteSpeed",
			   "Stop the OpenLiteSpeed service? Sites served only by OLS will go down.")." ".
	      &action_link("service_restart", "Restart OpenLiteSpeed",
			   "Restart the OpenLiteSpeed service?");
	}
else {
	print &action_link("service_start", "Start OpenLiteSpeed",
			   "Start the OpenLiteSpeed service?");
	}
print "</p>\n";

print "<p>".
      &action_link("reconcile", "Reconcile")." ".
      &action_link("validate", "Validate config")." ".
      &action_link("switch_ols", "Switch to OLS",
		   "Stop Apache and serve with OpenLiteSpeed?")." ".
      &action_link("switch_apache", "Switch to Apache",
		   "Stop OpenLiteSpeed and serve with Apache?").
      "</p>\n";

print "<p>Mode: ".
      &action_link("mode_mirror", "Set mirror")." ".
      &action_link("mode_primary", "Set primary").
      "</p>\n";

print "<h3>Bridged domains</h3>\n";
if (!@$domains) {
	print "<p>No bridged domains found (no files in /etc/ols-bridge/*.env).</p>\n";
	}
else {
	print "<table class=\"table\" width=\"100%\">\n";
	print "<thead><tr><th>Domain</th><th>vhost</th>".
	      "<th>HTTP</th><th>HTTPS</th><th>Sync</th></tr></thead><tbody>\n";
	foreach my $d (@$domains) {
		print "<tr>".
		      "<td>".&html_escape($d->{'domain'})."</td>".
		      "<td>".&html_escape($d->{'vh'})."</td>".
		      "<td>".&html_escape($d->{'http'})."</td>".
		      "<td>".&html_escape($d->{'https'})."</td>".
		      "<td>".&html_escape($d->{'sync'})."</td>".
		      "</tr>\n";
		}
	print "</tbody></table>\n";
	}

&ui_print_endpage("");
