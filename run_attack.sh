#!/bin/bash

# Configuration
HOST_FILE="${2:-host}"
if [[ ! -f "$HOST_FILE" ]]; then
  echo "Error: host file '$HOST_FILE' does not exist." >&2
  echo "Usage: $0 [host-file]" >&2
  echo "  host-file – a text file with one host per line, no spaces. Defaults to 'host'." >&2
  exit 1
fi
HOST=$(grep -v '^[[:space:]]*$' "$HOST_FILE" | grep -v '^[[:space:]]*#' | head -n 1)
export HOST

# Create results directory
mkdir -p results

# System settings
ulimit -n 65535
sudo sysctl -w net.inet.ip.portrange.first=16384 > /dev/null 2>&1
sudo sysctl -w net.inet.tcp.msl=2000 > /dev/null 2>&1

# Formatter for post-processing vegeta reports
# Example: vegeta report results/<slug>.bin | eval "$FORMATTER"
if command -v jq &>/dev/null; then
  FORMATTER='jq -r "\(.requests) reqs | \(.rate | floor) rps | \(.success * 100 | floor)% OK | p99 \(.latencies.\"99th\" / 1000000 | floor)ms"'
else
  FORMATTER='python3 -c "import sys,json; d=json.load(sys.stdin); print(f\"{d[chr(39)]requests[chr(39)]} reqs | {int(d[chr(39)]rate[chr(39)])} rps | {int(d[chr(39)]success[chr(39)]*100)}% OK | p99 {int(d[chr(39)]latencies[chr(39)][chr(39)]99th[chr(39)]/1e6)}ms\")"'
fi

run_attack() {
  local SLUG="$1"
  local ATTACK_HOST="${SLUG}.${HOST}"
  local TARGET_FILE="targets_${ATTACK_HOST}.http"

  # Generate per-host target file
  sed "s/TARGET_HOST/$ATTACK_HOST/g" targets.http >"targets/$TARGET_FILE"

  echo "Starting vegeta against targets/$TARGET_FILE"

  # Run attack and save binary results
  vegeta attack -rate="1000" -duration="10s" -targets="targets/$TARGET_FILE" >"results/${SLUG}.bin"

  echo "Finished attack against $ATTACK_HOST -> results/${SLUG}.bin"
}

SLUG_FILE="${1:-slugs}"

if [[ ! -f "$SLUG_FILE" ]]; then
  echo "Error: slug file '$SLUG_FILE' does not exist." >&2
  echo "Usage: $0 [slug-file]" >&2
  echo "  slug-file – a text file with one slug per line, no spaces. Defaults to 'slugs'." >&2
  exit 1
fi

# Validate: each non-empty line must be a single word without spaces
while IFS= read -r line || [[ -n "$line" ]]; do
  [[ -z "$line" ]] && continue
  [[ "$line" =~ ^[[:space:]]*# ]] && continue
  if [[ "$line" =~ [[:space:]] ]]; then
    echo "Error: slug file contains line with spaces: '$line'" >&2
    exit 1
  fi
done <"$SLUG_FILE"

export -f run_attack

# Process up to 20 in parallel, ignoring empty lines and comments
grep -v '^[[:space:]]*$' "$SLUG_FILE" | grep -v '^[[:space:]]*#' | \
  xargs -P 20 -I {} bash -c 'run_attack "$@"' _ {}
