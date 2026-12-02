#!/bin/sh
# Creates the opngw system user and reloads systemd. Services are not enabled automatically:
# copy an example from /usr/share/doc/opngw/examples to /etc/opngw, then
#   systemctl enable --now opngw-gateway
set -e
if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /usr/lib/sysusers.d/opngw.conf
fi
chgrp opngw /etc/opngw 2>/dev/null || true
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
