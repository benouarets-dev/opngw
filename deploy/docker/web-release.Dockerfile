# syntax=docker/dockerfile:1.7
# Release image of a console or the sign-in pages from a Next.js standalone build made beforehand
# (scripts/publish.sh, ADR-0075). The build is plain JavaScript, so one build serves every
# platform. Context: the assembled standalone server (server.js, .next, node_modules, public).
# Runtime: OPNGW_CONTROL_URL and OPNGW_PUBLIC_ORIGIN; the sign-in pages only OPNGW_LOGIN_API_URL.

ARG RUNTIME_IMAGE=gcr.io/distroless/nodejs22-debian12:nonroot

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY . ./
USER nonroot
ENV NODE_ENV=production PORT=3000 HOSTNAME=0.0.0.0 NEXT_TELEMETRY_DISABLED=1
EXPOSE 3000
CMD ["server.js"]
