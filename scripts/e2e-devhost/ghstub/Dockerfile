# The lab stand-in for GitHub of step monorepo (scripts/e2e-devhost.sh) and of
# scripts/e2e-tst/m18-monorepo.sh: Git smart HTTP and the REST calls of opngw's push path.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /ghstub .

FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends git ca-certificates >/dev/null \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /srv/git
COPY --from=build /ghstub /usr/local/bin/ghstub
EXPOSE 8080 443
ENTRYPOINT ["/usr/local/bin/ghstub"]
