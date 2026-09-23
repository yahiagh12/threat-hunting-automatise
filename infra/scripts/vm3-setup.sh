#!/usr/bin/env bash
# VM3 platform (Ubuntu Server 24.04) — Loki + Grafana, firewall, time server, Tailscale.
# BNF-11: fresh VM -> running platform in one command. Idempotent: safe to re-run.
#
#   git clone <repo> ~/threat-hunting-automatise && cd ~/threat-hunting-automatise
#   cp .env.example .env && nano .env          # GRAFANA_ADMIN_PASSWORD at least
#   sudo infra/scripts/vm3-setup.sh
#
# Env overrides: LAB_IF (default: auto-detect = the interface without the default route),
#                TS_AUTHKEY (non-interactive Tailscale).
set -euo pipefail

LAB_IP="10.10.10.10/24"
LAB_NET="10.10.10.0/24"
TS_HOSTNAME="vm3-lab"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="$REPO_DIR/.env"

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

# labnet has no gateway: it is the only physical interface that does not carry the default route
# (the NAT adapter does). tailscale0/docker bridges are ignored.
detect_lab_if() {
    local route_if
    route_if="$(ip -4 route show default | awk '{print $5; exit}')"
    ip -o link show | awk -F': ' '{print $2}' | sed 's/@.*//' \
        | grep -vE '^(lo|docker|br-|veth|tailscale)' | grep -vx "${route_if:-none}" || true
}

[[ $EUID -eq 0 ]] || die "run with sudo"
grep -q 'VERSION_ID="24.04"' /etc/os-release || die "Ubuntu Server 24.04 expected"
if [[ -z "${LAB_IF:-}" ]]; then
    LAB_IF="$(detect_lab_if)"
    [[ -n "$LAB_IF" && $(wc -l <<<"$LAB_IF") -eq 1 ]] \
        || die "cannot tell which interface is labnet ($(echo $LAB_IF)) — rerun with LAB_IF=<name> (ip -br link)"
fi
ip link show "$LAB_IF" >/dev/null 2>&1 || die "interface $LAB_IF not found (ip -br link)"

# --- .env sanity (BNF-06: no default account, real password) ---------------------------
[[ -f "$ENV_FILE" ]] || die "$ENV_FILE missing — cp .env.example .env and fill it"
# shellcheck disable=SC1090
set -a; source "$ENV_FILE"; set +a
[[ -n "${GRAFANA_ADMIN_USER:-}" && "${GRAFANA_ADMIN_USER}" != "admin" ]] \
    || die "GRAFANA_ADMIN_USER must be set and must not be 'admin' (BNF-06)"
[[ ${#GRAFANA_ADMIN_PASSWORD} -ge 12 ]] || die "GRAFANA_ADMIN_PASSWORD must be >= 12 characters (BNF-06)"
chmod 600 "$ENV_FILE"

log "Hostname and labnet address ($LAB_IF = $LAB_IP)"
hostnamectl set-hostname vm3-platform
cat > /etc/netplan/60-labnet.yaml <<EOF
# threat-hunting lab — adapter 1, VMware LAN segment 'labnet' (static, no gateway)
network:
  version: 2
  ethernets:
    $LAB_IF:
      dhcp4: false
      addresses: [$LAB_IP]
EOF
chmod 600 /etc/netplan/60-labnet.yaml
netplan apply

log "Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q docker.io docker-compose-v2 chrony ufw curl jq sqlite3 python3.12-venv
systemctl enable --now docker

# Docker's own logs must not eat the disk (disk is the binding constraint on the host)
if [[ ! -f /etc/docker/daemon.json ]]; then
    cat > /etc/docker/daemon.json <<'EOF'
{ "log-driver": "json-file", "log-opts": { "max-size": "10m", "max-file": "3" } }
EOF
    systemctl restart docker
fi

log "Time server for the isolated lab (VM1/VM2 have no internet — Loki needs sane clocks)"
cat > /etc/chrony/conf.d/labnet.conf <<EOF
allow $LAB_NET
local stratum 10
EOF
systemctl restart chrony

log "Tailscale ($TS_HOSTNAME) — the only door into the lab for teammates"
if ! command -v tailscale >/dev/null; then
    curl -fsSL https://tailscale.com/install.sh | sh
fi
if ! tailscale status >/dev/null 2>&1; then
    if [[ -n "${TS_AUTHKEY:-}" ]]; then
        tailscale up --hostname="$TS_HOSTNAME" --authkey="$TS_AUTHKEY"
    else
        echo "Open the URL below in a browser and log in with the team Tailscale account:"
        tailscale up --hostname="$TS_HOSTNAME"
    fi
fi

log "Firewall (BNF-06: services reachable only from labnet and the tailnet)"
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw allow in on tailscale0 to any port 22 proto tcp comment 'ssh via tailnet'
ufw allow in on tailscale0 to any port 3000 proto tcp comment 'grafana via tailnet'
ufw allow in on tailscale0 to any port 3100 proto tcp comment 'loki api via tailnet'
ufw allow in on "$LAB_IF" from "$LAB_NET" to any port 3100 proto tcp comment 'fluent-bit push from VM1/VM2'
ufw allow in on "$LAB_IF" from "$LAB_NET" to any port 123 proto udp comment 'ntp for VM1/VM2'
ufw allow in on tailscale0 to any port 41641 proto udp comment 'tailscale direct'
ufw --force enable
ufw status verbose

log "Loki + Grafana"
docker compose --env-file "$ENV_FILE" -f "$REPO_DIR/infra/docker-compose.yml" up -d --pull missing

for i in $(seq 1 60); do
    if [[ "$(curl -s http://127.0.0.1:3100/ready)" == "ready" ]]; then break; fi
    [[ $i -eq 60 ]] && die "Loki not ready after 120 s — docker logs loki"
    sleep 2
done
curl -s http://127.0.0.1:3000/api/health | jq -r '"Grafana " + .version + " — database " + .database'

log "Done"
cat <<EOF
Loki    : http://$TS_HOSTNAME:3100   (labnet: http://10.10.10.10:3100)
Grafana : http://$TS_HOSTNAME:3000   user '$GRAFANA_ADMIN_USER'
Check   : infra/scripts/check-collection.sh
EOF
