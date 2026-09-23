#!/usr/bin/env bash
# Collection chain acceptance check (L-04) — run on VM3, or anywhere on the tailnet:
#
#   infra/scripts/check-collection.sh                  # default LOKI_URL=http://127.0.0.1:3100
#   LOKI_URL=http://vm3-lab:3100 infra/scripts/check-collection.sh
#
# BF-01  Sysmon IDs 1,3,7,8,10,11,13,22 + Security + PowerShell present
# BF-02  auditd, authlog, syslog, nginx present
# BF-03  only the contract labels exist; every stream has host/source/system
# BF-04  retention configured and the compactor applies it
# Exit code = number of failed checks.
set -uo pipefail

LOKI_URL="${LOKI_URL:-http://127.0.0.1:3100}"
WINDOW="${WINDOW:-24h}"
fails=0

command -v jq >/dev/null || { echo "jq is required (apt install jq)"; exit 1; }

ok()   { printf '  \033[32m[ ok ]\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m[FAIL]\033[0m %s\n' "$*"; fails=$((fails + 1)); }
section() { printf '\n\033[1m%s\033[0m\n' "$*"; }

# instant query -> "label_value count" lines; a rejected query is reported, never read as "no data"
query() {
    local response code
    response="$(curl -sG --max-time 30 -w '\n%{http_code}' "$LOKI_URL/loki/api/v1/query" --data-urlencode "query=$1")"
    code="${response##*$'\n'}"
    response="${response%$'\n'*}"
    if [[ "$code" != "200" ]]; then
        printf '  \033[31m[QUERY ERROR %s]\033[0m %s\n' "$code" "$response" >&2
        return
    fi
    jq -r --arg by "${2:-}" '.data.result[]? | "\(if $by == "" then "all" else .metric[$by] end) \(.value[1])"' <<<"$response"
}

section "Loki at $LOKI_URL"
if [[ "$(curl -s --max-time 5 "$LOKI_URL/ready")" == "ready" ]]; then ok "ready"; else fail "not ready"; exit 1; fi

section "BF-04 — retention"
config="$(curl -s --max-time 10 "$LOKI_URL/config")"
# /config also prints an unrelated `retention_period: 0s` (table manager): keep the non-zero one
retention="$(grep -E '^\s+retention_period:' <<<"$config" | awk '$2 != "0s" {print $2; exit}')"
enabled="$(grep -m1 -E '^\s+retention_enabled:' <<<"$config" | awk '{print $2}')"
[[ -n "$retention" && "$retention" != "0s" ]] && ok "retention_period = $retention" || fail "retention_period not set"
[[ "$enabled" == "true" ]] && ok "compactor retention_enabled = true" || fail "compactor retention disabled — nothing is ever purged"

section "BF-03 — label schema"
labels="$(curl -s --max-time 10 "$LOKI_URL/loki/api/v1/labels" | jq -r '.data[]?' | sort | tr '\n' ' ')"
extra="$(tr ' ' '\n' <<<"$labels" | grep -vxE 'host|source|system|event_id|' || true)"
if [[ -z "$extra" ]]; then ok "labels: $labels"; else fail "labels outside the contract: $(tr '\n' ' ' <<<"$extra")(R-07)"; fi
# every stream selected by ANY contract label must carry host, source and system
start_ns="$(( ($(date +%s) - 86400) * 1000000000 ))"
series="$(curl -sG --max-time 30 "$LOKI_URL/loki/api/v1/series" --data-urlencode "start=$start_ns" \
    --data-urlencode 'match[]={host=~".+"}' --data-urlencode 'match[]={source=~".+"}' \
    --data-urlencode 'match[]={system=~".+"}')"
total="$(jq '.data | length' <<<"$series")"
bad="$(jq -c '[.data[] | select(.host == null or .source == null or .system == null)]' <<<"$series")"
if [[ "$bad" == "[]" ]]; then ok "$total streams (24h), 100% labelled host/source/system"
else fail "streams missing host/source/system: $bad"; fi

check_sources() {
    local host="$1"; shift
    local counts; counts="$(query "sum by (source) (count_over_time({host=\"$host\"} [$WINDOW]))" source)"
    for src in "$@"; do
        local n; n="$(awk -v s="$src" '$1 == s {print $2}' <<<"$counts")"
        if [[ -n "$n" && "$n" != "0" ]]; then ok "$host / $src: $n lines ($WINDOW)"; else fail "$host / $src: nothing in $WINDOW"; fi
    done
}

section "BF-01 — Windows (vm1-win)"
check_sources vm1-win sysmon winsecurity powershell
ids="$(query "sum by (event_id) (count_over_time({host=\"vm1-win\", source=\"sysmon\"} [$WINDOW]))" event_id)"
for id in 1 3 7 8 10 11 13 22; do
    n="$(awk -v i="$id" '$1 == i {print $2}' <<<"$ids")"
    if [[ -n "$n" ]]; then ok "Sysmon $id: $n"; else fail "Sysmon $id: none (generate it: see docs/lab-install.md step 6)"; fi
done

section "BF-02 — Linux (vm2-linux)"
check_sources vm2-linux authlog syslog auditd nginx

section "Contract reference query (LSASS access, hunt H-03)"
ref='sum(count_over_time({source="sysmon", event_id="10"} | json | TargetImage =~ "(?i).*\\\\lsass\\.exe" | SourceImage !~ "(?i).*\\\\(MsMpEng|svchost)\\.exe" ['"$WINDOW"']))'
n="$(query "$ref" | awk '{print $2}')"
if [[ -n "$n" ]]; then ok "reference query returns $n events"; else fail "reference query returns nothing (run an LSASS access test on VM1)"; fi

section "Result"
if [[ $fails -eq 0 ]]; then echo "  all checks passed"; else echo "  $fails check(s) failed"; fi
exit "$fails"
