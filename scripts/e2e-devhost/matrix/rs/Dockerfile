# Matrix application in Rust (scripts/e2e-devhost.sh, ADR-0121): the binary cross-compiled by the
# script's build step for glibc 2.36.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --chmod=755 matrix-rs /matrix
EXPOSE 8080
ENTRYPOINT ["/matrix"]
