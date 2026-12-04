# Bundle of the matrix isolate (scripts/e2e-devhost.sh, ADR-0121): index.js with the `postgres`
# driver, bundled by the script's build step, in /worker of an image that never runs.
FROM scratch
COPY dist/index.js /worker/index.js
