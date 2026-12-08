# Images of control, gateway and agent from prebuilt x86_64 binaries (scripts/e2e-devhost.sh):
# the same user and directories as deploy/docker/Dockerfile and opngw-agent's Dockerfile, on
# distroless Debian 13 (the binaries are built natively on the Debian 13 Docker host with
# devbuild). The agent image has buildctl for builds from repositories (step monorepo).
FROM moby/buildkit:v0.20.0 AS buildkit

FROM busybox:1.37 AS dirs
RUN mkdir -p /dirs/var/lib/opngw /dirs/shared /dirs/var/lib/opngw-agent /dirs/var/lib/opngw-storage \
      /dirs/var/lib/opngw-database /dirs/var/lib/opngw-bindings /dirs/var/lib/opngw-objects \
      /dirs/var/lib/opngw-dns \
    && chown -R 65532:65532 /dirs

FROM gcr.io/distroless/cc-debian13:nonroot AS base
COPY --from=dirs /dirs/ /
USER nonroot

FROM base AS control
COPY --chmod=755 opngw-control /usr/local/bin/opngw-control
WORKDIR /var/lib/opngw
ENTRYPOINT ["/usr/local/bin/opngw-control"]
CMD ["--config", "/etc/opngw/control.toml"]

FROM base AS gateway
COPY --chmod=755 opngw-gateway /usr/local/bin/opngw-gateway
WORKDIR /var/lib/opngw
ENTRYPOINT ["/usr/local/bin/opngw-gateway"]
CMD ["--config", "/etc/opngw/gateway.toml"]

FROM base AS agent
COPY --chmod=755 opngw-agent /usr/local/bin/opngw-agent
COPY --from=buildkit /usr/bin/buildctl /usr/local/bin/buildctl
WORKDIR /var/lib/opngw-agent
ENTRYPOINT ["/usr/local/bin/opngw-agent"]
CMD ["run"]
