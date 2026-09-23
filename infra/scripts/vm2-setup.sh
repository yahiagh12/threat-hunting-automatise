#!/usr/bin/env bash
# VM2 Linux target (Ubuntu Server 24.04) — auditd, Nginx, SSH, Fluent Bit -> Loki. BF-02.
# Idempotent. Needs internet once: run "lab-vmware.ps1 provision" on the host first, then
#
#   sudo vmhgfs-fuse .host:/infra /mnt -o allow_other,ro    # VMware shared folder (open-vm-tools)
#   sudo bash /mnt/scripts/vm2-setup.sh
#
# then power off and run "lab-vmware.ps1 isolate" on the host.
# Env overrides: LAB_IF (default: auto-detect = the interface without the default route).
set -euo pipefail

LAB_IP="10.10.10.12/24"
LOKI="10.10.10.10:3100"
FLUENT_BIT_VERSION="5.1.*"

INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

# labnet has no gateway: it is the only physical interface that does not carry the default route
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

log "Hostname and labnet address ($LAB_IF = $LAB_IP)"
hostnamectl set-hostname vm2-linux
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

log "Packages (log sources)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q auditd nginx openssh-server rsyslog chrony curl gpg

log "Fluent Bit $FLUENT_BIT_VERSION (official repository)"
if [[ ! -f /usr/share/keyrings/fluentbit-keyring.gpg ]]; then
    curl -fsSL https://packages.fluentbit.io/fluentbit.key | gpg --dearmor -o /usr/share/keyrings/fluentbit-keyring.gpg
fi
echo "deb [signed-by=/usr/share/keyrings/fluentbit-keyring.gpg] https://packages.fluentbit.io/ubuntu/noble noble main" \
    > /etc/apt/sources.list.d/fluent-bit.list
apt-get update -q
apt-get install -y -q "fluent-bit=$FLUENT_BIT_VERSION"
apt-mark hold fluent-bit    # no surprise upgrades mid-project

log "Time from VM3 (the lab has no internet once isolated)"
sed -i -E 's/^(pool|server) /# &/' /etc/chrony/chrony.conf
echo "server 10.10.10.10 iburst" > /etc/chrony/conf.d/labnet.conf
systemctl restart chrony

log "auditd rules (execution, persistence, account changes)"
install -d -m 700 /root/.ssh /var/spool/cron    # watched dirs must exist or the rule is rejected
install -m 640 "$INFRA_DIR/vm2/audit.rules" /etc/audit/rules.d/50-threat-hunting.rules
sed -i -E 's/^log_format = .*/log_format = ENRICHED/' /etc/audit/auditd.conf
augenrules --load
systemctl enable --now auditd

log "Nginx and SSH"
systemctl enable --now nginx ssh

log "Fluent Bit config"
install -d -m 750 /var/lib/fluent-bit/state /var/lib/fluent-bit/buffer
install -m 640 "$INFRA_DIR/fluent-bit/linux/fluent-bit.yaml" /etc/fluent-bit/fluent-bit.yaml
install -m 640 "$INFRA_DIR/fluent-bit/linux/linux.lua" /etc/fluent-bit/linux.lua
/opt/fluent-bit/bin/fluent-bit --dry-run -c /etc/fluent-bit/fluent-bit.yaml >/dev/null \
    || die "fluent-bit.yaml does not validate"

# BNF-08: always restart; use the YAML config instead of the packaged .conf
install -d /etc/systemd/system/fluent-bit.service.d
cat > /etc/systemd/system/fluent-bit.service.d/override.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/fluent-bit/fluent-bit.yaml
Restart=always
RestartSec=5
EOF
systemctl daemon-reload
systemctl enable fluent-bit
systemctl restart fluent-bit

log "Checks"
sleep 3
systemctl is-active --quiet fluent-bit || die "fluent-bit is not running — journalctl -u fluent-bit"
curl -s http://127.0.0.1:2020/api/v1/health && echo
if curl -s --max-time 3 "http://$LOKI/ready" | grep -q ready; then
    echo "Loki reachable at $LOKI"
    logger -t lab-setup "vm2-linux setup finished"   # should appear in Loki: {host="vm2-linux",source="syslog"}
else
    echo "WARNING: Loki not reachable at $LOKI yet (is VM3 up?). Fluent Bit buffers on disk until it is."
fi

cat <<'EOF'

Done. Now: sudo poweroff, then on the host:  .\infra\scripts\lab-vmware.ps1 isolate
EOF
