# syntax=docker/dockerfile:1.7
# Release images from binaries built beforehand (scripts/publish.sh, ADR-0075): nothing is compiled
# here, so every platform builds without emulation. Same runtime as deploy/docker/Dockerfile:
# distroless, non-root, no shell. Context: the release staging directory with
#   bin/<amd64|arm64>/  opngw-control, opngw-gateway, opngw-edge, opngw-agent
#   rootfs/             state directories, owned by the non-root user
# Targets: control, gateway, edge, agent.

ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot
# buildctl for image builds of hosted applications (agent image only).
ARG BUILDKIT_IMAGE=moby/buildkit:v0.20.0

FROM ${BUILDKIT_IMAGE} AS buildkit

FROM ${RUNTIME_IMAGE} AS base
COPY --chown=65532:65532 rootfs/ /

FROM base AS control
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY bin/${TARGETARCH}/opngw-control /usr/local/bin/opngw-control
USER nonroot
WORKDIR /var/lib/opngw
EXPOSE 8080 8081 8444
ENTRYPOINT ["/usr/local/bin/opngw-control"]
CMD ["--config", "/etc/opngw/control.toml"]

FROM base AS gateway
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY bin/${TARGETARCH}/opngw-gateway /usr/local/bin/opngw-gateway
USER nonroot
WORKDIR /var/lib/opngw
EXPOSE 8443 8444 9090
ENTRYPOINT ["/usr/local/bin/opngw-gateway"]
CMD ["--config", "/etc/opngw/gateway.toml"]

FROM base AS edge
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY bin/${TARGETARCH}/opngw-edge /usr/local/bin/opngw-edge
USER nonroot
WORKDIR /var/lib/opngw
EXPOSE 8443 9091
ENTRYPOINT ["/usr/local/bin/opngw-edge"]
CMD ["--config", "/etc/opngw/edge.toml"]

# Runner, storage and database node: the runner needs the Docker Engine socket of the host.
FROM base AS agent
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw-agent" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY bin/${TARGETARCH}/opngw-agent /usr/local/bin/opngw-agent
COPY --from=buildkit /usr/bin/buildctl /usr/local/bin/buildctl
USER nonroot
WORKDIR /var/lib/opngw-agent
ENTRYPOINT ["/usr/local/bin/opngw-agent"]
CMD ["run"]
