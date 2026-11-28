#!/bin/sh
# Removes leftovers of a previous VPN session. Safe to run whenever the tunnel is down.
#
# If openconnect is killed instead of exiting cleanly, its disconnect hook never runs and
# the VPN's DNS server stays registered in resolvconf. That server is only reachable through
# the tunnel, so once the tunnel is gone no name resolves, including the VPN gateway itself,
# and the service can never reconnect. systemd runs this after every stop and before every start.
ip link delete gpoc0 2>/dev/null
ip link delete gpd0 2>/dev/null
command -v resolvconf >/dev/null 2>&1 && resolvconf -d gpoc0 2>/dev/null
exit 0
