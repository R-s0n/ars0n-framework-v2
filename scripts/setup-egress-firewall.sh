#!/usr/bin/env bash
# Idempotent Linux host egress firewall for Ars0n Framework v2 scanner networks.
#
# Blocks cloud instance metadata endpoints (AWS/DO/GCP/Azure 169.254.0.0/16, Alibaba 100.100.100.200,
# IPv6 link-local fe80::/10, AWS IPv6 IMDS fd00:ec2::254/128) and private RFC1918/CGNAT/ULA ranges
# from leaving scanner-net (br-ars0n-scan) and keeper-egress-net (br-ars0n-keep), while preserving:
#   - Intra-bridge traffic (so scanners can reach the canary oracle:8000 on br-ars0n-scan)
#   - ESTABLISHED,RELATED return traffic
#   - Public internet target egress
#
# Usage:
#   sudo ./scripts/setup-egress-firewall.sh                  # Apply rules (blocks IMDS + RFC1918)
#   sudo ./scripts/setup-egress-firewall.sh --imds-only      # Block IMDS/link-local only (for private lab scanning)
#   sudo ./scripts/setup-egress-firewall.sh --install-systemd # Apply rules AND install/enable boot systemd unit
#   sudo ./scripts/setup-egress-firewall.sh --check          # Verify rules are active (exit 0/1)
#   sudo ./scripts/setup-egress-firewall.sh --remove         # Remove Ars0n egress chain and jumps
set -euo pipefail

CHAIN="ARS0N-EGRESS"
BRIDGES=("br-ars0n-scan" "br-ars0n-keep" "br-ars0n-tools")
IMDS_ONLY=0
INSTALL_SYSTEMD=0
MODE="apply"

for arg in "$@"; do
  case "$arg" in
    --imds-only) IMDS_ONLY=1 ;;
    --install-systemd) INSTALL_SYSTEMD=1 ;;
    --check) MODE="check" ;;
    --remove) MODE="remove" ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "[ERROR] This script must run as root (use sudo)." >&2
    exit 1
  fi
}

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

check_rules() {
  if ! has_cmd iptables; then
    echo "[FAIL] iptables not found on host." >&2
    exit 1
  fi
  if ! iptables -L "$CHAIN" -n >/dev/null 2>&1; then
    echo "[FAIL] Chain $CHAIN does not exist." >&2
    exit 1
  fi
  if ! iptables -C "$CHAIN" -d 169.254.0.0/16 -j DROP 2>/dev/null; then
    echo "[FAIL] Chain $CHAIN is missing IMDS DROP rule (169.254.0.0/16)." >&2
    exit 1
  fi
  for br in "${BRIDGES[@]}"; do
    if ! iptables -C DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null; then
      echo "[FAIL] DOCKER-USER is missing jump for $br -> $CHAIN." >&2
      exit 1
    fi
  done
  echo "[PASS] Ars0n scanner egress firewall ($CHAIN) is active on ${BRIDGES[*]}."
}

remove_rules() {
  for br in "${BRIDGES[@]}"; do
    while iptables -D DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null; do :; done
    if has_cmd ip6tables; then
      while ip6tables -D DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null; do :; done
    fi
  done
  iptables -F "$CHAIN" 2>/dev/null || true
  iptables -X "$CHAIN" 2>/dev/null || true
  if has_cmd ip6tables; then
    ip6tables -F "$CHAIN" 2>/dev/null || true
    ip6tables -X "$CHAIN" 2>/dev/null || true
  fi
  echo "[OK] Removed $CHAIN egress firewall rules."
}

apply_rules() {
  if ! has_cmd iptables; then
    echo "[ERROR] iptables is required on the Linux host." >&2
    exit 1
  fi

  # Ensure DOCKER-USER exists (created by Docker daemon).
  if ! iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    iptables -N DOCKER-USER
  fi

  # Create or flush dedicated IPv4 sub-chain.
  iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"

  # 1. Always permit return traffic and intra-bridge traffic (e.g. scanner -> canary oracle:8000).
  iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  for br in "${BRIDGES[@]}"; do
    iptables -A "$CHAIN" -i "$br" -o "$br" -j RETURN
  done

  # 2. Always block cloud metadata and link-local destinations.
  iptables -A "$CHAIN" -d 169.254.0.0/16 -j DROP
  iptables -A "$CHAIN" -d 100.100.100.200/32 -j DROP
  iptables -A "$CHAIN" -d 127.0.0.0/8 -j DROP

  # 3. Block private VPC / LAN / CGNAT destinations unless --imds-only was explicitly requested.
  if [[ "$IMDS_ONLY" -eq 0 ]]; then
    iptables -A "$CHAIN" -d 10.0.0.0/8 -j DROP
    iptables -A "$CHAIN" -d 172.16.0.0/12 -j DROP
    iptables -A "$CHAIN" -d 192.168.0.0/16 -j DROP
    iptables -A "$CHAIN" -d 100.64.0.0/10 -j DROP
  fi

  iptables -A "$CHAIN" -j RETURN

  # Wire DOCKER-USER jumps idempotently at the top of DOCKER-USER.
  for br in "${BRIDGES[@]}"; do
    while iptables -D DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null; do :; done
    iptables -I DOCKER-USER 1 -i "$br" -j "$CHAIN"
  done

  # Mirror IPv6 blocks if ip6tables is available.
  if has_cmd ip6tables; then
    if ip6tables -L DOCKER-USER -n >/dev/null 2>&1 || ip6tables -N DOCKER-USER 2>/dev/null; then
      ip6tables -N "$CHAIN" 2>/dev/null || ip6tables -F "$CHAIN"
      ip6tables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      for br in "${BRIDGES[@]}"; do
        ip6tables -A "$CHAIN" -i "$br" -o "$br" -j RETURN
      done
      ip6tables -A "$CHAIN" -d fe80::/10 -j DROP
      ip6tables -A "$CHAIN" -d fd00:ec2::254/128 -j DROP
      ip6tables -A "$CHAIN" -d ::1/128 -j DROP
      if [[ "$IMDS_ONLY" -eq 0 ]]; then
        ip6tables -A "$CHAIN" -d fc00::/7 -j DROP
      fi
      ip6tables -A "$CHAIN" -j RETURN
      for br in "${BRIDGES[@]}"; do
        while ip6tables -D DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null; do :; done
        ip6tables -I DOCKER-USER 1 -i "$br" -j "$CHAIN"
      done
    fi
  fi

  echo "[OK] Applied Ars0n scanner egress firewall ($CHAIN) on ${BRIDGES[*]} (imds_only=${IMDS_ONLY})."
}

install_systemd_unit() {
  local script_abs
  script_abs="$(readlink -f "$0")"
  local flag=""
  if [[ "$IMDS_ONLY" -eq 1 ]]; then
    flag=" --imds-only"
  fi
  cat > /etc/systemd/system/ars0n-egress-firewall.service <<EOF
[Unit]
Description=Ars0n Framework v2 Scanner Egress Firewall (DOCKER-USER)
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${script_abs}${flag}
ExecStop=${script_abs} --remove

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now ars0n-egress-firewall.service
  echo "[OK] Installed and enabled /etc/systemd/system/ars0n-egress-firewall.service"
}

case "$MODE" in
  check)
    check_rules
    ;;
  remove)
    require_root
    remove_rules
    ;;
  apply)
    require_root
    apply_rules
    if [[ "$INSTALL_SYSTEMD" -eq 1 ]]; then
      install_systemd_unit
    fi
    check_rules
    ;;
esac
