#!/bin/bash
# Runs every setup 3 times, each in its own container with no network. Stops on the first failed run.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=agent-own-identity:1
for setup in shared-key own-key-all own-key-least short-token token-outside; do
  for r in 1 2 3; do
    out=results/raw/$setup-r$r
    rm -rf "$out"
    # run as the calling user, so on Linux the logs in results/raw/ are not owned by root
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD":/w "$IMAGE" python run.py "$setup" "/w/$out"
    test -s "$out/run.jsonl" || { echo "no run log for $out" >&2; exit 1; }
    echo "done $setup r$r"
  done
done
