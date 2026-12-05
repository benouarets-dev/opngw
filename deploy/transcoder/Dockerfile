# syntax=docker/dockerfile:1.7
# opngw's transcoder (ADR-0131 §5): one-off containers on runners that turn a Stream upload into
# an H.264/AAC ladder with HLS and DASH manifests over shared CMAF segments, a thumbnail and the
# MP4 download, and run Media Transformations (ADR-0131 §7). The driver talks to the control
# plane's job API only (OPNGW_JOB_URL with OPNGW_JOB_TOKEN); it has no other credential.
#
#   docker build -t opngw-transcoder deploy/transcoder
FROM alpine:3.22
LABEL org.opencontainers.image.source="https://github.com/benouarets-dev/opngw" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
RUN apk add --no-cache ffmpeg curl jq findutils \
 && adduser -D -u 10001 transcoder
COPY --chmod=755 driver.sh /usr/local/bin/opngw-transcoder
USER transcoder
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/opngw-transcoder"]
