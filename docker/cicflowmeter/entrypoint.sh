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
# Extractor B keeps terminated TCP flows in currentFlows until 5-tuple reuse or EOF;
# default ~1.9 GiB JVM heap OOMs on 13 GB CIC-IDS2017 PCAPs without an explicit heap cap.
export JAVA_OPTS="${JAVA_OPTS:--Xms1g -Xmx6g -XX:+UseG1GC}"

# Stage both input PCAP (via 4 MiB sequential reads) and output CSV on container-local ext4.
# libpcap's tiny read()s and InsertCsvRow's per-flow open/write/close are ~30x slower over 9p/NTFS.
LOCAL_WORK="$(mktemp -d /tmp/cfm_work.XXXXXX)"
trap 'rm -rf "$LOCAL_WORK"' EXIT
LOCAL_IN="$LOCAL_WORK/in"
LOCAL_OUT="$LOCAL_WORK/out"
mkdir -p "$LOCAL_IN" "$LOCAL_OUT"

if [ -f "$INPUT_PATH" ]; then
  LOCAL_TARGET="$LOCAL_IN/$(basename "$INPUT_PATH")"
  dd if="$INPUT_PATH" of="$LOCAL_TARGET" bs=4M status=none
else
  LOCAL_TARGET="$INPUT_PATH"
fi

cd /CICFlowMeter/bin
if ! ./cfm "$LOCAL_TARGET" "$LOCAL_OUT" "$FLOW_TIMEOUT_US" "$ACTIVITY_TIMEOUT_US" > "$LOCAL_OUT/cfm.log"; then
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
