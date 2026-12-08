# The disposable Docker host of scripts/e2e-devhost.sh with E2E_HOST=local: Docker in Docker
# (privileged) with what install.sh and the script's remote commands use. It runs on the local
# Docker Engine, so the installation, its runner's containers, networks and volumes and every image
# stay inside it; `down` removes the container and its volume and touches nothing else.
FROM docker:28-dind
RUN apk add --no-cache bash coreutils curl findutils gawk git grep iproute2 jq openssl \
      procps sed tar util-linux
# There is no systemd here, so install.sh leaves the host firewall out (with a warning). The host
# kernel restricts unprivileged user namespaces, which makes install.sh load an AppArmor profile for
# rootless BuildKit; the local mode runs the privileged BuildKit (--buildkit privileged), which
# needs no profile, so loading one is a no-op here.
RUN printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/apparmor_parser && chmod 755 /usr/local/bin/apparmor_parser \
    && mkdir -p /etc/apparmor.d
