#!/bin/sh
# Runs a command in a free heavy-build slot of the dev host (steps images and workers of
# scripts/e2e-devhost.sh): the first of /srv/build/.heavy.1.lock and .heavy.2.lock that is free,
# as devbuild picks them, else the next one that becomes free (devbuild's own fallback waits on
# slot 1 only, so a queue there does not hold up a free slot 2). The lock stays held by the
# command (file descriptor 9) until it ends.
while :; do
  for i in 1 2; do
    exec 9>"/srv/build/.heavy.$i.lock"
    if flock -n 9; then
      exec "$@"
    fi
    exec 9>&-
  done
  sleep 5
done
