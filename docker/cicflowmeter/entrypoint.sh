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

# CICFlowMeter's InsertCsvRow opens, appends one line, and closes the output CSV on every flow.
# Staging on container-local ext4 avoids millions of cross-OS bind-mount syscalls on Windows/macOS.
LOCAL_OUT="$(mktemp -d /tmp/cfm_out.XXXXXX)"
trap 'rm -rf "$LOCAL_OUT"' EXIT

cd /CICFlowMeter/bin
if ! ./cfm "$INPUT_PATH" "$LOCAL_OUT" "$FLOW_TIMEOUT_US" "$ACTIVITY_TIMEOUT_US" > "$LOCAL_OUT/cfm.log"; then
  tail -c 4096 "$LOCAL_OUT/cfm.log" >&2 || true
  exit 1
fi

tr '\r' '\n' < "$LOCAL_OUT/cfm.log" | tail -n 5

shopt -s nullglob
csv_files=("$LOCAL_OUT"/*.csv)
if [ "${#csv_files[@]}" -eq 0 ]; then
  echo "ERROR: CICFlowMeter produced no CSV files in $LOCAL_OUT" >&2
  exit 1
fi
cp -f "${csv_files[@]}" "$OUTPUT_DIR/"
