#!/usr/bin/env bash
# Remote dev account on VM3 for a teammate without a VM (Youssef): SSH over Tailscale only,
# key auth only, Python 3.12 venv with WeasyPrint (GTK/Pango) for report generation.
#
#   sudo infra/scripts/provision-dev-user.sh youssef /tmp/youssef_ed25519.pub
#
# BNF-03: the account's processes run in a capped systemd slice so a dev session can never
# starve Loki/Grafana. Measure BNF-03 with dev sessions closed anyway (docs/lab-install.md).
set -euo pipefail

DEV_USER="${1:?usage: $0 <username> <ssh-public-key-file>}"
PUBKEY_FILE="${2:?usage: $0 <username> <ssh-public-key-file>}"
MEM_MAX="${DEV_MEM_MAX:-768M}"
CPU_QUOTA="${DEV_CPU_QUOTA:-50%}"

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ "$DEV_USER" =~ ^[a-z][a-z0-9_-]{1,30}$ ]] || die "invalid username '$DEV_USER'"
[[ -f "$PUBKEY_FILE" ]] || die "public key file not found: $PUBKEY_FILE"
ssh-keygen -l -f "$PUBKEY_FILE" >/dev/null 2>&1 || die "$PUBKEY_FILE is not a valid SSH public key"
grep -q "PRIVATE KEY" "$PUBKEY_FILE" && die "that is a PRIVATE key — ask for the .pub file"

log "System packages (Python 3.12 + WeasyPrint runtime)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3.12-venv python3-pip git \
    libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core fonts-liberation

log "Account $DEV_USER (no sudo, no password)"
if ! id "$DEV_USER" >/dev/null 2>&1; then
    adduser --disabled-password --gecos "" "$DEV_USER"
fi
install -d -m 700 -o "$DEV_USER" -g "$DEV_USER" "/home/$DEV_USER/.ssh"
install -m 600 -o "$DEV_USER" -g "$DEV_USER" "$PUBKEY_FILE" "/home/$DEV_USER/.ssh/authorized_keys"

log "SSH: key only for $DEV_USER (port 22 is already reachable only via tailscale0 — ufw)"
cat > "/etc/ssh/sshd_config.d/60-dev-$DEV_USER.conf" <<EOF
Match User $DEV_USER
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding local
    X11Forwarding no
EOF
sshd -t
systemctl reload ssh

log "Resource cap: MemoryMax=$MEM_MAX CPUQuota=$CPU_QUOTA for all of $DEV_USER's processes"
uid="$(id -u "$DEV_USER")"
systemctl set-property "user-$uid.slice" MemoryMax="$MEM_MAX" CPUQuota="$CPU_QUOTA"

log "Python 3.12 venv in /home/$DEV_USER/venv + WeasyPrint smoke test"
sudo -u "$DEV_USER" -H bash -euo pipefail <<'EOF'
cd ~
[[ -d venv ]] || python3.12 -m venv venv
./venv/bin/pip install -q --upgrade pip
./venv/bin/pip install -q "weasyprint>=62" "jinja2>=3.1"
./venv/bin/python - <<'PY'
import weasyprint
weasyprint.HTML(string="<h1>WeasyPrint OK</h1>").write_pdf("/tmp/weasyprint-smoke.pdf")
print("WeasyPrint", weasyprint.__version__, "-> /tmp/weasyprint-smoke.pdf")
PY
grep -q 'venv/bin/activate' ~/.bashrc || echo 'source ~/venv/bin/activate' >> ~/.bashrc
EOF

log "Done"
cat <<EOF
Still to do by hand (Tailscale admin console, team account):
  - invite $DEV_USER's device to the tailnet (Users -> Invite, or share the vm3-lab machine)
Then $DEV_USER connects with:
  ssh $DEV_USER@vm3-lab
  git clone <repo> && cd threat-hunting-automatise && pip install -r requirements.txt
  Loki API from VM3: http://127.0.0.1:3100   Grafana: http://vm3-lab:3000 (own browser)
EOF
