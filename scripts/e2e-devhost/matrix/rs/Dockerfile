# Matrix application in Rust (scripts/e2e-devhost.sh, ADR-0121): the binary built by the script's
# build step on the Debian 13 Docker host.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --chmod=755 matrix-rs /matrix
EXPOSE 8080
ENTRYPOINT ["/matrix"]
