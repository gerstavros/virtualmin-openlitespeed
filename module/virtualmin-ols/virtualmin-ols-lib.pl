# Functions for the Virtualmin OpenLiteSpeed bridge plugin.
use strict;
use warnings;
our (%access, %config);
our $module_config_directory;

BEGIN { push(@INC, ".."); };
eval "use WebminCore;";
&init_config();
%access = &get_module_acl();

our $BRIDGE = -x "/usr/local/sbin/ols-bridge" ? "/usr/local/sbin/ols-bridge"
                                              : "/opt/ols-bridge/bin/ols-bridge";

# run_bridge(@args)
# Runs ols-bridge without a shell. Returns (exit_code, output).
sub run_bridge
{
my @args = @_;
open(my $fh, "-|", $BRIDGE, @args) or return (127, "cannot run $BRIDGE: $!");
local $/;
my $out = <$fh> // "";
close($fh);
return ($? >> 8, $out);
}

# bridge_mode()
sub bridge_mode
{
my ($rc, $out) = &run_bridge("mode");
$out =~ s/\s+$//;
return $rc == 0 ? $out : "";
}

1;
