# Matrix application in Go (scripts/e2e-devhost.sh, ADR-0121): the binary cross-compiled by the
# script's build step.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --chmod=755 matrix-go /matrix
EXPOSE 8080
ENTRYPOINT ["/matrix"]
