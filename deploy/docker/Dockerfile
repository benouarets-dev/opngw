# syntax=docker/dockerfile:1.7
# One image per component (ADR-0004): distroless, non-root, no shell. Build from the repository root:
#   docker build -f deploy/docker/Dockerfile --target gateway -t opngw/gateway .
# Targets: control, gateway, edge. The node agent (runner, storage and database node) is built from
# https://github.com/benouarets-dev/opngw-agent. Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 …

ARG RUST_IMAGE=rust:1.100-bookworm
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot

FROM ${RUST_IMAGE} AS build
WORKDIR /src
# Small build machines: LTO and a single codegen unit need several GB of memory.
ARG CARGO_PROFILE_RELEASE_LTO=thin
ARG CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
ARG CARGO_BUILD_JOBS=0
ENV CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO} \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CARGO_PROFILE_RELEASE_CODEGEN_UNITS}
COPY . .
# Compose builds several images at once: one build at a time per cache (the Cargo registry is
# shared; each image has a target directory of its own).
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=opngw-target,sharing=locked \
    # Cargo reads CARGO_BUILD_JOBS (an ARG is in the environment here) and refuses 0: 0 means all cores.
    if [ "$CARGO_BUILD_JOBS" = "0" ]; then unset CARGO_BUILD_JOBS; fi; \
    cargo build --release --locked -p opngw-control -p opngw-gateway -p opngw-edge \
    && mkdir -p /out /dirs/var/lib/opngw /dirs/shared \
    && cp target/release/opngw-control target/release/opngw-gateway target/release/opngw-edge /out/

# Only the binaries (scripts/package.sh exports them with --output).
FROM scratch AS artifacts
COPY --from=build /out/ /

FROM ${RUNTIME_IMAGE} AS control
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/opngw-control /usr/local/bin/opngw-control
# State and the directory shared with nodes (sync CA), owned by the non-root user.
COPY --from=build --chown=65532:65532 /dirs/ /
USER nonroot
WORKDIR /var/lib/opngw
EXPOSE 8080 8081 8444
ENTRYPOINT ["/usr/local/bin/opngw-control"]
CMD ["--config", "/etc/opngw/control.toml"]

FROM ${RUNTIME_IMAGE} AS gateway
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/opngw-gateway /usr/local/bin/opngw-gateway
# State and the directory shared with nodes (sync CA), owned by the non-root user.
COPY --from=build --chown=65532:65532 /dirs/ /
USER nonroot
WORKDIR /var/lib/opngw
EXPOSE 8443 8444 9090
ENTRYPOINT ["/usr/local/bin/opngw-gateway"]
CMD ["--config", "/etc/opngw/gateway.toml"]

FROM ${RUNTIME_IMAGE} AS edge
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/opngw-edge /usr/local/bin/opngw-edge
# State and the directory shared with nodes (sync CA), owned by the non-root user.
COPY --from=build --chown=65532:65532 /dirs/ /
USER nonroot
WORKDIR /var/lib/opngw
EXPOSE 8443 9091
ENTRYPOINT ["/usr/local/bin/opngw-edge"]
CMD ["--config", "/etc/opngw/edge.toml"]
