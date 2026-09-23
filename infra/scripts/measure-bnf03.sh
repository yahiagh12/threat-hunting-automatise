#!/usr/bin/env bash
# BNF-03 / OBJ-07 — VM3 footprint, to report every sprint. Run on VM3:
#
#   sudo infra/scripts/measure-bnf03.sh [minutes=10]
#
# Samples every 10 s: VM RAM used, per-container RAM (Loki, Grafana), average CPU over the
# whole window. Target: VM3 <= 2 GB RAM, average CPU < 50% on 2 vCPU.
# Close dev SSH sessions first (or run with VM3 at 3 GB and read the "services" line) —
# docs/lab-install.md explains which one the team chose.
set -euo pipefail

MINUTES="${1:-10}"
INTERVAL=10
SAMPLES=$(( MINUTES * 60 / INTERVAL ))
RAM_BUDGET_MB=2048

[[ $EUID -eq 0 ]] || { echo "run with sudo (docker stats)"; exit 1; }

cpu_snapshot() { awk '/^cpu /{ idle=$5+$6; total=0; for(i=2;i<=NF;i++) total+=$i; print idle, total }' /proc/stat; }
to_mb() {  # "123.4MiB" / "1.2GiB" -> MB
    awk '{ v=$1; if (v ~ /GiB/) { sub(/GiB/,"",v); v*=1024 } else if (v ~ /MiB/) { sub(/MiB/,"",v) } else if (v ~ /KiB/) { sub(/KiB/,"",v); v/=1024 } printf "%d", v }'
}

echo "Measuring VM3 for $MINUTES min ($SAMPLES samples)..."
others="$(who | grep -vc "^$(logname 2>/dev/null || echo root) " || true)"
[[ "$others" -gt 0 ]] && echo "WARNING: $others other login session(s) open — they count in the VM total."

read -r idle0 total0 < <(cpu_snapshot)
max_vm=0; max_loki=0; max_grafana=0; sum_vm=0
for _ in $(seq 1 "$SAMPLES"); do
    vm="$(free -m | awk '/^Mem:/{print $3}')"
    loki="$(docker stats --no-stream --format '{{.MemUsage}}' loki | awk '{print $1}' | to_mb)"
    grafana="$(docker stats --no-stream --format '{{.MemUsage}}' grafana | awk '{print $1}' | to_mb)"
    (( vm > max_vm )) && max_vm=$vm
    (( loki > max_loki )) && max_loki=$loki
    (( grafana > max_grafana )) && max_grafana=$grafana
    sum_vm=$(( sum_vm + vm ))
    sleep "$INTERVAL"
done
read -r idle1 total1 < <(cpu_snapshot)

cpu="$(awk -v i=$((idle1 - idle0)) -v t=$((total1 - total0)) 'BEGIN { printf "%.1f", 100 * (1 - i / t) }')"
avg_vm=$(( sum_vm / SAMPLES ))
services=$(( max_loki + max_grafana ))
ram_ok=$([[ $max_vm -le $RAM_BUDGET_MB ]] && echo PASS || echo FAIL)
cpu_ok=$(awk -v c="$cpu" 'BEGIN { print (c < 50 ? "PASS" : "FAIL") }')

cat <<EOF

| Date | Window | VM3 RAM avg / peak | Loki peak | Grafana peak | Services | CPU avg (2 vCPU) | BNF-03 |
|---|---|---|---|---|---|---|---|
| $(date +%F) | ${MINUTES} min | ${avg_vm} / ${max_vm} MB | ${max_loki} MB | ${max_grafana} MB | ${services} MB | ${cpu} % | RAM ${ram_ok} · CPU ${cpu_ok} |

(paste the row into docs/lab-install.md -> "Suivi BNF-03")
EOF
