# syntax=docker/dockerfile:1.7
# Updater of an opngw installation (ADR-0079): carries out updates requested in the platform
# console with install.sh. Needs the Docker CLI with the Compose plugin and the tools install.sh
# uses (bash, git, curl, openssl, GNU coreutils), plus jq for its own files and sqlite for the copy
# of the control database taken before an update (rolled back with it, ADR-0079 addendum).
FROM docker:27.5.1-cli
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
# The installation directory belongs to the host's user; git runs as root here.
RUN apk add --no-cache bash coreutils curl findutils git jq openssl sqlite \
 && git config --system --add safe.directory '*'
COPY --chmod=755 updater.sh /usr/local/bin/opngw-updater
ENTRYPOINT ["/usr/local/bin/opngw-updater"]
