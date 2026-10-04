#!/usr/bin/env bash
# BNF-01 — end-to-end latency, VM2: event written -> queryable in Loki. Target p95 <= 60 s.
#
#   infra/scripts/latency-probe.sh [samples=20]
#
# Each sample writes a unique marker to syslog (logger), then polls Loki every 0.5 s.
set -euo pipefail

SAMPLES="${1:-20}"
LOKI_URL="${LOKI_URL:-http://10.10.10.10:3100}"
TIMEOUT_S=120
results=()

command -v jq >/dev/null || { echo "jq is required (apt install jq)"; exit 1; }

for i in $(seq 1 "$SAMPLES"); do
    marker="latency-probe-$(cat /proc/sys/kernel/random/uuid)"
    start_ns="$(date +%s%N)"
    logger -t latency-probe "$marker"
    found=""
    while :; do
        n="$(curl -sG --max-time 5 "$LOKI_URL/loki/api/v1/query_range" \
            --data-urlencode "query={host=\"vm2-linux\", source=\"syslog\"} |= \"$marker\"" \
            --data-urlencode "start=$((start_ns - 5000000000))" --data-urlencode "limit=1" \
            | jq '[.data.result[]?.values[]] | length' 2>/dev/null || echo 0)"
        now_ns="$(date +%s%N)"
        if [[ "$n" -gt 0 ]]; then found="$(( (now_ns - start_ns) / 1000000 ))"; break; fi
        if (( (now_ns - start_ns) / 1000000000 > TIMEOUT_S )); then break; fi
        sleep 0.5
    done
    if [[ -n "$found" ]]; then
        printf 'sample %2d: %6d ms\n' "$i" "$found"; results+=("$found")
    else
        printf 'sample %2d: NOT FOUND after %d s\n' "$i" "$TIMEOUT_S"; results+=("$((TIMEOUT_S * 1000))")
    fi
done

printf '%s\n' "${results[@]}" | sort -n | awk -v n="$SAMPLES" '
    { v[NR] = $1; sum += $1 }
    END {
        p95 = v[int(0.95 * n + 0.999)]
        printf "\nvm2-linux  n=%d  min=%d ms  avg=%d ms  p95=%d ms  max=%d ms  -> BNF-01 %s\n",
               n, v[1], sum / n, p95, v[n], (p95 <= 60000 ? "PASS" : "FAIL")
        exit (p95 <= 60000 ? 0 : 1)
    }'
