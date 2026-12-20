# Common functions for the OpenLiteSpeed bridge module.

use strict;
use warnings;

BEGIN { push(@INC, ".."); };
eval "use WebminCore;";
&init_config();
our %access = &get_module_acl();
our (%config, %text, %in, %module_info, $module_name, $module_root_directory, $module_var_directory);

our $BRIDGE = -x "/usr/local/sbin/ols-bridge" ? "/usr/local/sbin/ols-bridge"
                                              : "/opt/ols-bridge/bin/ols-bridge";

# run_bridge(@args)
# Runs the bridge command without a shell and returns (exit_code, output).
sub run_bridge
{
my @args = @_;
open(my $fh, "-|", $BRIDGE, @args) or return (127, "cannot run $BRIDGE: $!");
local $/;
my $out = <$fh> // "";
close($fh);
return ($? >> 8, $out);
}

# bridge_status()
# Returns (mode, lsws, apache2, reconcile, healthcheck, \@domains) or undef.
sub bridge_status
{
my ($rc, $out) = &run_bridge("status");
return undef if ($rc != 0);
my ($mode, $lsws, $apache2);
my @domains;
foreach my $line (split(/\r?\n/, $out)) {
	next if ($line eq "");
	if ($line =~ /^mode=(\S+)\s+lsws=(\S+)\s+apache2=(\S+)/) {
		($mode, $lsws, $apache2) = ($1, $2, $3);
		next;
	}
	if ($line =~ /^(\S+)\s+(\S+)\s+http=(\S+)\s+https=(\S+)\s+sync=(\S+)/) {
		push(@domains, { domain => $1, vh => $2, http => $3,
				 https => $4, sync => $5 });
	}
	}
return ($mode, $lsws, $apache2, \@domains);
}

# action_link(name, label, confirm)
sub action_link
{
my ($name, $label, $confirm) = @_;
my $onclick = $confirm ? "return confirm('$confirm');" : "";
return "<form method=\"post\" action=\"action.cgi\" style=\"display:inline\">".
       "<input type=\"hidden\" name=\"action\" value=\"$name\">".
       "<button type=\"submit\" onclick=\"$onclick\">$label</button></form>";
}
