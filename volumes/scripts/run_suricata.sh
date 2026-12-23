#!/bin/bash

# Exit immediately if a command exits with a non-zero status
set -e

# ── IDS_* contract (backward-compatible fallbacks for old var names) ──────────
IDS_MODE="${IDS_MODE:-}"
IDS_QUEUE="${IDS_QUEUE:-${QUEUE:-1}}"
# Rules file: explicit override > selected IDS mode > old RULES_FILE fallback.
# Base images may set RULES_FILE=local.rules, which must not override IDS_MODE from Compose.
if [ -n "${IDS_RULES_FILE:-}" ]; then
    : # already set
elif [ -n "$IDS_MODE" ] && [ "$IDS_MODE" != "custom" ]; then
    IDS_RULES_FILE="/home/suricaty/custom/${IDS_MODE}.rules"
elif [ -n "${RULES_FILE:-}" ]; then
    IDS_RULES_FILE="$RULES_FILE"
else
    IDS_RULES_FILE=""
fi
IDS_CONF_FILE="${IDS_CONF_FILE:-${SURICATA_CONFIG:-/home/suricaty/custom/suricata.yaml}}"
IDS_DAQ_MODE="${IDS_DAQ_MODE:-nfq}"

SURICATA_BIN="${SURICATA_BIN:-suricata}"

echo "[INFO] IDS_MODE=$IDS_MODE  rules=$IDS_RULES_FILE  daq=$IDS_DAQ_MODE  queue=$IDS_QUEUE"

SURICATA_CMD="$SURICATA_BIN -c $IDS_CONF_FILE"

# Load only the mode-specific rules file (overrides include-rules-files in yaml)
[ -n "$IDS_RULES_FILE" ] && SURICATA_CMD="$SURICATA_CMD -S $IDS_RULES_FILE"

# -k none: disable checksum validation (NFQ path strips outer checksum context)
SURICATA_CMD="$SURICATA_CMD -k none"

case "$IDS_DAQ_MODE" in
nfq)
    SURICATA_CMD="$SURICATA_CMD -q $IDS_QUEUE"
    ;;
afpacket)
    INTERFACE="${INTERFACE:-$(ip -o link show | awk -F': ' 'NR==1{print $2}')}"
    SURICATA_CMD="$SURICATA_CMD -i $INTERFACE"
    ;;
pcap)
    INTERFACE="${INTERFACE:-$(ip -o link show | awk -F': ' 'NR==1{print $2}')}"
    SURICATA_CMD="$SURICATA_CMD --pcap=$INTERFACE"
    ;;
esac

echo "[INFO] Running: $SURICATA_CMD"
sudo $SURICATA_CMD
