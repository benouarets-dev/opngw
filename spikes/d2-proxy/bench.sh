#!/usr/bin/env bash
# Runs the D2 spike benchmark: both proxies against the same upstream, TLS 1.3, via oha.
# Usage: ./bench.sh [duration]   (default 15s)
# oha is built locally with rustls: the Homebrew build uses macOS native TLS, which lacks TLS 1.3.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

DURATION="${1:-15s}"
BIN=target/release

cargo build --release --quiet
[ -f cert.pem ] || "$BIN/gencert"
[ -x .tools/bin/oha ] || CARGO_TARGET_DIR=target/tools cargo install oha --locked --root .tools --quiet
OHA=.tools/bin/oha

"$BIN/upstream" & UP=$!
"$BIN/proxy_hyper" & HY=$!
"$BIN/proxy_pingora" >/dev/null 2>&1 & PG=$!
trap 'kill $UP $HY $PG 2>/dev/null || true' EXIT
sleep 1

rss() { ps -o rss= -p "$1" | awk '{printf "%.1f MiB", $1/1024}'; }

echo "idle RSS: hyper $(rss $HY), pingora $(rss $PG)"
for body in 1k 64k; do
  echo "baseline (oha -> upstream, plain HTTP/1.1, 64 conns, $body): $("$OHA" --no-tui --ipv4 -z "$DURATION" -c 64 \
    --output-format json "http://localhost:9000/$body" | python3 -c 'import json,sys; print("%.0f req/s" % json.load(sys.stdin)["summary"]["requestsPerSec"])')"
done
printf '\n%-8s %-5s %-6s %-5s %10s %9s %9s %9s %12s\n' proxy body proto conns req/s p50_ms p99_ms ok% peak_RSS

for body in 1k 64k; do
  for proto in http1 http2; do
    for conns in 64 256; do
      for name in hyper pingora; do
        if [ "$name" = hyper ]; then port=8443 pid=$HY; else port=8444 pid=$PG; fi
        flags=(--insecure --ipv4 --no-tui -z "$DURATION" -c "$conns" --output-format json)
        [ "$proto" = http2 ] && flags+=(--http2 -p 4)
        peak=0
        ( while kill -0 "$pid" 2>/dev/null; do ps -o rss= -p "$pid"; sleep 0.5; done ) > rss.log &
        sampler=$!
        json=$("$OHA" "${flags[@]}" "https://localhost:$port/$body")
        kill $sampler 2>/dev/null; wait $sampler 2>/dev/null || true
        peak=$(sort -n rss.log | tail -1)
        sleep 3 # let upstream TIME_WAIT sockets drain between runs
        echo "$json" | python3 -c "
import json,sys
d=json.load(sys.stdin); s=d['summary']; p=d['latencyPercentiles']
print('%-8s %-5s %-6s %-5s %10.0f %9.2f %9.2f %9.2f %8.1f MiB' % ('$name','$body','$proto','$conns',
  s['requestsPerSec'], p['p50']*1000, p['p99']*1000, s['successRate']*100, $peak/1024))"
      done
    done
  done
done
rm -f rss.log
