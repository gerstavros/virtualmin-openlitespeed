#!/usr/bin/perl
# Perform a bridge action requested from index.cgi.

use strict;
use warnings;
require './litespeed-lib.pl';
our (%text, %module_info, %config, %access, %in, $module_name, $BRIDGE);

my %allowed = (
	service_start   => [ "service", "start" ],
	service_stop    => [ "service", "stop" ],
	service_restart => [ "service", "restart" ],
	reconcile       => [ "reconcile" ],
	validate        => [ "validate" ],
	switch_ols      => [ "switch", "ols" ],
	switch_apache   => [ "switch", "apache" ],
	mode_mirror     => [ "mode", "mirror" ],
	mode_primary    => [ "mode", "primary" ],
	);
my $action = $in{'action'};
my $args = $allowed{$action};
if (!$args) {
	&redirect("index.cgi");
	}

my ($rc, $out) = &run_bridge(@$args);
my $status = $rc == 0 ? "OK" : "FAILED (exit $rc)";
my $msg = "Action <b>$action</b>: $status";
print &ui_print_header("OpenLiteSpeed action", $module_info{'desc'}, "", undef, 1, 1);
print "<p>$msg</p>\n";
print "<pre style=\"white-space:pre-wrap\">".&html_escape($out)."</pre>\n";
print "<p><a href=\"index.cgi\">Back to OpenLiteSpeed</a></p>\n";
&ui_print_endpage("");
