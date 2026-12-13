#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: entrypoint.sh <input_pcap_or_dir> <output_dir> [flow_timeout_s=120] [activity_timeout_s=5]" >&2
  exit 2
fi

INPUT_PATH="$1"
OUTPUT_DIR="$2"
FLOW_TIMEOUT_S="${3:-120}"
ACTIVITY_TIMEOUT_S="${4:-5}"

FLOW_TIMEOUT_US=$((FLOW_TIMEOUT_S * 1000000))
ACTIVITY_TIMEOUT_US=$((ACTIVITY_TIMEOUT_S * 1000000))

mkdir -p "$OUTPUT_DIR"
export TZ=UTC

cd /CICFlowMeter/bin
exec ./cfm "$INPUT_PATH" "$OUTPUT_DIR" "$FLOW_TIMEOUT_US" "$ACTIVITY_TIMEOUT_US"
