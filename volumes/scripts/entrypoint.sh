#!/bin/sh
#
# Suricata container entrypoint.
#
# Reads IDS_MODE to determine which NFQ iptables rules to insert, then
# delegates to run_suricata.sh. Cleans up iptables on exit.
#
# IDS_MODE values:
#   n2     — NGAP/SCTP port 38412  (AMF ↔ gNB)
#   n3     — GTP-U/UDP port 2152   (gNB ↔ UPF) + ogstun FORWARD chain
#   n4     — PFCP/UDP  port 8805   (SMF ↔ UPF)
#   sbi    — HTTP-2/TCP port 7777  (Open5GS inter-NF SBI)
#   custom — arbitrary rule strings via RULE_IN / RULE_OUT
#   (empty)— same as custom
#
# Custom mode variables:
#   RULE_IN   — full iptables rule args for inbound  (e.g. "-i ens3 -p tcp --dport 9999 -j NFQUEUE --queue-num 1 --queue-bypass")
#   RULE_OUT  — full iptables rule args for outbound (optional)
#   CHAIN_IN  — iptables chain for RULE_IN  (default: INPUT)
#   CHAIN_OUT — iptables chain for RULE_OUT (default: OUTPUT)
#
# Rules hot-reload (no restart needed):
#   suricatasc -c reload-rules
#   kill -USR2 <suricata-pid>

set -eu

log()  { echo "[INFO] $(date '+%Y-%m-%d %H:%M:%S') $*"; }
warn() { echo "[WARN] $(date '+%Y-%m-%d %H:%M:%S') $*"; }

# ── Configuration ─────────────────────────────────────────────────────────────
IDS_MODE="${IDS_MODE:-}"
IDS_QUEUE="${IDS_QUEUE:-1}"

N2_IF="${N2_IF:-lo}"
N2_PORT="${N2_PORT:-38412}"
N3_IF="${N3_IF:-ens3}"
N3_PORT="${N3_PORT:-2152}"
TUN_IF="${TUN_IF:-ogstun}"
N4_IF="${N4_IF:-lo}"
N4_PORT="${N4_PORT:-8805}"
SBI_IF="${SBI_IF:-lo}"
SBI_PORT="${SBI_PORT:-7777}"

# ── iptables helpers ──────────────────────────────────────────────────────────

del_rule_all() {
    table="$1"; shift; chain="$1"; shift; rule="$*"
    while sudo iptables -t "$table" -C "$chain" $rule 2>/dev/null; do
        sudo iptables -t "$table" -D "$chain" $rule 2>/dev/null || true
    done
}

add_rule_once() {
    table="$1"; shift; chain="$1"; shift; rule="$*"
    log "Adding rule: table=$table chain=$chain $rule"
    if sudo iptables -t "$table" -C "$chain" $rule 2>/dev/null; then
        log "Rule already present"
    else
        sudo iptables -t "$table" -I "$chain" 1 $rule
    fi
}

# Three distinct network models, each needing a different chain *and*
# direction pairing for "traffic to the NF's well-known port" (TO_NF, the
# attack/request leg) vs. "traffic from the NF's well-known port" (FROM_NF,
# the reply leg):
#
#   lo (Kubernetes): AMF/gNB run hostNetwork and share the host's own netns,
#     so loopback traffic to the NF's port transits INPUT and the NF's own
#     replies transit OUTPUT — loopback traffic hits both chains symmetrically
#     for both directions, so this pairing already catches everything.
#     Validated working — do not change.
#
#   br-* (Docker): the attacker runs --network host and is a third-party
#     client connecting OUT to a bridge-networked NF — the *reverse* of the
#     lo case: traffic to the NF's port is generated locally by the host, so
#     it leaves via OUTPUT; any reply from the NF arrives addressed to the
#     host via INPUT. Using the lo pairing here silently drops every packet.
#     Genuine NF-to-NF chatter on the same bridge (neither end is the host,
#     e.g. AMF<->gNB signaling) is true L2-forwarded traffic, so setup_rules()
#     also adds a FORWARD pair for br-* (requires br_netfilter and
#     net.bridge.bridge-nf-call-iptables=1 on the host).
#
#   other (ens3/ogstun, physical/tunnel ifaces): neither endpoint is the
#     host — genuinely forwarded traffic, both directions on FORWARD.
_iface_chains() {
    case "$1" in
        lo)
            CHAIN_TO_NF="INPUT";    IFACE_TO_NF="-i $1"
            CHAIN_FROM_NF="OUTPUT"; IFACE_FROM_NF="-o $1"
            BRIDGE_FORWARD=false
            ;;
        br-*)
            CHAIN_TO_NF="OUTPUT";  IFACE_TO_NF="-o $1"
            CHAIN_FROM_NF="INPUT"; IFACE_FROM_NF="-i $1"
            BRIDGE_FORWARD=true
            ;;
        *)
            CHAIN_TO_NF="FORWARD";   IFACE_TO_NF="-i $1"
            CHAIN_FROM_NF="FORWARD"; IFACE_FROM_NF="-o $1"
            BRIDGE_FORWARD=false
            ;;
    esac
}

# Signal for the n3 outer-GTP-U rule below, which (unlike n2/n4/sbi) has no
# interface restriction of its own to dispatch on — it deliberately matches
# any interface for the Kubernetes ClusterIP-DNAT case. Reuses N2_IF's
# resolved value (driver_resolve_ips() sets it to "br-*" only on the Docker
# driver) purely as a "are we on the Docker bridge topology" signal.
_is_docker_bridge_topology() {
    case "${N2_IF:-lo}" in
        br-*) return 0 ;;
        *)    return 1 ;;
    esac
}

# Kubernetes NFs use pod network namespaces. Match protocol ports after service
# DNAT on FORWARD, plus host-originated attack traffic on OUTPUT/INPUT. No NIC
# names or host-visible ogstun are assumed, and unrelated pod traffic is excluded.
kubernetes_pod_rules() {
    local operation="$1" proto port
    case "$IDS_MODE" in
        n2) proto=sctp; port="$N2_PORT" ;;
        n3) proto=udp; port="$N3_PORT" ;;
        n4) proto=udp; port="$N4_PORT" ;;
        sbi) proto=tcp; port="$SBI_PORT" ;;
        *) return 1 ;;
    esac
    "$operation" filter FORWARD "-p $proto --dport $port -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
    "$operation" filter FORWARD "-p $proto --sport $port -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
    "$operation" filter OUTPUT "-p $proto --dport $port -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
    "$operation" filter INPUT "-p $proto --sport $port -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
}

# ── Interface-specific iptables setup ────────────────────────────────────────

setup_rules() {
    if [ "${IDS_KUBERNETES_POD_NETWORK:-false}" = true ]; then
        kubernetes_pod_rules add_rule_once
        return $?
    fi
    log "IDS_MODE=$IDS_MODE — inserting NFQ rules (queue=$IDS_QUEUE)..."
    modprobe xt_sctp 2>/dev/null || log "xt_sctp not loaded; falling back to ip_proto:132"

    case "$IDS_MODE" in
    n2)
        # This DAQ never requests NFQA_CFG_F_GSO on its queue, unlike
        # libdaq's nfq module (Snort) which always does. For SCTP traffic
        # (NGAP, this mode's whole purpose) that means the kernel's
        # nfnetlink_queue runs the generic skb_checksum_help() on every
        # CHECKSUM_PARTIAL packet before reinjecting it — and that helper
        # has no SCTP/CRC32c awareness, so it corrupts the checksum
        # trailer. The far end then silently drops the packet. Work around
        # it by disabling SCTP checksum offload at the two SCTP endpoints
        # (e.g. `ethtool -K <if> tx-checksum-sctp off`) whenever this mode
        # is active.
        # Nothing to do in this script itself; documented here since it's
        # the least obvious place someone would otherwise look.
        _iface_chains "$N2_IF"
        if iptables -p sctp --help 2>&1 | grep -q 'destination port'; then
            add_rule_once filter "$CHAIN_TO_NF"   "$IFACE_TO_NF -p sctp --dport $N2_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            add_rule_once filter "$CHAIN_FROM_NF" "$IFACE_FROM_NF -p sctp --sport $N2_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            if [ "$BRIDGE_FORWARD" = true ]; then
                add_rule_once filter FORWARD "-i $N2_IF -p sctp --dport $N2_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
                add_rule_once filter FORWARD "-o $N2_IF -p sctp --sport $N2_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            fi
        else
            add_rule_once filter "$CHAIN_TO_NF"   "$IFACE_TO_NF -p 132 -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            add_rule_once filter "$CHAIN_FROM_NF" "$IFACE_FROM_NF -p 132 -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            if [ "$BRIDGE_FORWARD" = true ]; then
                add_rule_once filter FORWARD "-i $N2_IF -p 132 -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
                add_rule_once filter FORWARD "-o $N2_IF -p 132 -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            fi
        fi
        ;;
    n3)
        # ogstun FORWARD chain — scoped to the GTP-U decap tunnel interface only.
        # Do NOT use a bare "-j NFQUEUE" on FORWARD: that captures all pod-to-pod
        # cluster traffic, flooding the queue with irrelevant DNS/SBI traffic and
        # causing midstream TCP drops on existing Open5GS NF connections at startup.
        # On Docker this interface lives inside the UPF container's own netns and
        # is invisible to the host, so this pair is a structural no-op there
        # regardless of chain choice.
        # Left as-is — it is correct for Kubernetes (hostNetwork UPF).
        add_rule_once filter FORWARD "-i $TUN_IF -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        add_rule_once filter FORWARD "-o $TUN_IF -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        # Outer GTP-U packets. No interface restriction: on Kubernetes ClusterIP
        # DNAT may route via any interface (dport->INPUT/sport->OUTPUT is correct
        # there). On Docker the attacker is a host-network client connecting OUT
        # to a bridge IP — the reverse direction, see _iface_chains above.
        if _is_docker_bridge_topology; then
            add_rule_once filter OUTPUT "-p udp --dport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            add_rule_once filter INPUT  "-p udp --sport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            # Bridge-to-bridge GTP-U: gNB→UPF iperf/user-plane traffic flows on the
            # docker_open5gs_default bridge (same bridge as N2_IF), not through the
            # host OUTPUT/INPUT above. Requires br_netfilter + bridge-nf-call-iptables=1
            # (Makefile.setup — already required for N2 bridge fix).
            add_rule_once filter FORWARD "-i $N2_IF -p udp --dport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            add_rule_once filter FORWARD "-o $N2_IF -p udp --sport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        else
            add_rule_once filter INPUT  "-p udp --dport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            add_rule_once filter OUTPUT "-p udp --sport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        fi
        ;;
    n4)
        _iface_chains "$N4_IF"
        add_rule_once filter "$CHAIN_TO_NF"   "$IFACE_TO_NF -p udp --dport $N4_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        add_rule_once filter "$CHAIN_FROM_NF" "$IFACE_FROM_NF -p udp --sport $N4_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        if [ "$BRIDGE_FORWARD" = true ]; then
            add_rule_once filter FORWARD "-i $N4_IF -p udp --dport $N4_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            add_rule_once filter FORWARD "-o $N4_IF -p udp --sport $N4_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        fi
        ;;
    sbi)
        _iface_chains "$SBI_IF"
        add_rule_once filter "$CHAIN_TO_NF"   "$IFACE_TO_NF -p tcp --dport $SBI_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        add_rule_once filter "$CHAIN_FROM_NF" "$IFACE_FROM_NF -p tcp --sport $SBI_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        if [ "$BRIDGE_FORWARD" = true ]; then
            add_rule_once filter FORWARD "-i $SBI_IF -p tcp --dport $SBI_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            add_rule_once filter FORWARD "-o $SBI_IF -p tcp --sport $SBI_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        fi
        ;;
    ""|custom)
        # Custom rule strings — set RULE_IN / RULE_OUT to arbitrary iptables args.
        # CHAIN_IN / CHAIN_OUT default to INPUT / OUTPUT.
        CHAIN_IN="${CHAIN_IN:-INPUT}"
        CHAIN_OUT="${CHAIN_OUT:-OUTPUT}"
        if [ -n "${RULE_IN:-}" ]; then
            add_rule_once filter "$CHAIN_IN" $RULE_IN
        fi
        if [ -n "${RULE_OUT:-}" ]; then
            add_rule_once filter "$CHAIN_OUT" $RULE_OUT
        fi
        if [ -z "${RULE_IN:-}" ] && [ -z "${RULE_OUT:-}" ]; then
            warn "IDS_MODE is empty/custom but RULE_IN and RULE_OUT are both unset — no iptables rules inserted"
        fi
        ;;
    *)
        warn "Unknown IDS_MODE='$IDS_MODE' — no iptables rules inserted"
        ;;
    esac
}

cleanup_rules() {
    if [ "${IDS_KUBERNETES_POD_NETWORK:-false}" = true ]; then
        kubernetes_pod_rules del_rule_all
        return $?
    fi
    log "Removing NFQ rules (mode=${IDS_MODE:-custom}, queue=$IDS_QUEUE)..."
    case "$IDS_MODE" in
    n2)
        _iface_chains "$N2_IF"
        if iptables -p sctp --help 2>&1 | grep -q 'destination port'; then
            del_rule_all filter "$CHAIN_TO_NF"   "$IFACE_TO_NF -p sctp --dport $N2_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            del_rule_all filter "$CHAIN_FROM_NF" "$IFACE_FROM_NF -p sctp --sport $N2_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            if [ "$BRIDGE_FORWARD" = true ]; then
                del_rule_all filter FORWARD "-i $N2_IF -p sctp --dport $N2_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
                del_rule_all filter FORWARD "-o $N2_IF -p sctp --sport $N2_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            fi
        else
            del_rule_all filter "$CHAIN_TO_NF"   "$IFACE_TO_NF -p 132 -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            del_rule_all filter "$CHAIN_FROM_NF" "$IFACE_FROM_NF -p 132 -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            if [ "$BRIDGE_FORWARD" = true ]; then
                del_rule_all filter FORWARD "-i $N2_IF -p 132 -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
                del_rule_all filter FORWARD "-o $N2_IF -p 132 -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            fi
        fi
        ;;
    n3)
        del_rule_all filter FORWARD "-i $TUN_IF -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        del_rule_all filter FORWARD "-o $TUN_IF -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        if _is_docker_bridge_topology; then
            del_rule_all filter OUTPUT "-p udp --dport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            del_rule_all filter INPUT  "-p udp --sport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            del_rule_all filter FORWARD "-i $N2_IF -p udp --dport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            del_rule_all filter FORWARD "-o $N2_IF -p udp --sport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        else
            del_rule_all filter INPUT  "-p udp --dport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            del_rule_all filter OUTPUT "-p udp --sport $N3_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        fi
        ;;
    n4)
        _iface_chains "$N4_IF"
        del_rule_all filter "$CHAIN_TO_NF"   "$IFACE_TO_NF -p udp --dport $N4_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        del_rule_all filter "$CHAIN_FROM_NF" "$IFACE_FROM_NF -p udp --sport $N4_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        if [ "$BRIDGE_FORWARD" = true ]; then
            del_rule_all filter FORWARD "-i $N4_IF -p udp --dport $N4_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            del_rule_all filter FORWARD "-o $N4_IF -p udp --sport $N4_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        fi
        ;;
    sbi)
        _iface_chains "$SBI_IF"
        del_rule_all filter "$CHAIN_TO_NF"   "$IFACE_TO_NF -p tcp --dport $SBI_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        del_rule_all filter "$CHAIN_FROM_NF" "$IFACE_FROM_NF -p tcp --sport $SBI_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        if [ "$BRIDGE_FORWARD" = true ]; then
            del_rule_all filter FORWARD "-i $SBI_IF -p tcp --dport $SBI_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
            del_rule_all filter FORWARD "-o $SBI_IF -p tcp --sport $SBI_PORT -j NFQUEUE --queue-num $IDS_QUEUE --queue-bypass"
        fi
        ;;
    ""|custom)
        CHAIN_IN="${CHAIN_IN:-INPUT}"
        CHAIN_OUT="${CHAIN_OUT:-OUTPUT}"
        [ -n "${RULE_IN:-}"  ] && del_rule_all filter "$CHAIN_IN"  $RULE_IN
        [ -n "${RULE_OUT:-}" ] && del_rule_all filter "$CHAIN_OUT" $RULE_OUT
        ;;
    esac
    log "Cleanup done."
}

# ── Signal handling ───────────────────────────────────────────────────────────

on_term() {
    warn "Got SIGTERM/INT/HUP → cleanup + stop child"
    cleanup_rules
    if [ -n "${CHILD_PID:-}" ]; then
        kill -TERM "$CHILD_PID" 2>/dev/null || true
        wait "$CHILD_PID" 2>/dev/null || true
    fi
    exit 0
}

trap on_term TERM INT HUP
trap cleanup_rules EXIT

# ── Startup ───────────────────────────────────────────────────────────────────

log "Suricata container starting (IDS_MODE=${IDS_MODE:-custom}, queue=$IDS_QUEUE)..."
sleep 1
setup_rules

if [ ! -x /home/suricaty/scripts/run_suricata.sh ]; then
    warn "Script /home/suricaty/scripts/run_suricata.sh not found or not executable!"
fi

log "Executing run_suricata script..."
/home/suricaty/scripts/run_suricata.sh &
CHILD_PID="$!"
wait "$CHILD_PID"
