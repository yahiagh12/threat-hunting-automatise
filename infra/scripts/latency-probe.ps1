<#
.SYNOPSIS
    BNF-01 - end-to-end latency, VM1: event written -> queryable in Loki. Target p95 <= 60 s.

.DESCRIPTION
    Each sample runs a PowerShell script block containing a unique marker (logged as event 4104
    by script block logging), then polls Loki every 0.5 s until the marker is returned.

        .\latency-probe.ps1 -Samples 20
#>
param(
    [int]$Samples = 20,
    [string]$LokiUrl = 'http://10.10.10.10:3100',
    [int]$TimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'
$results = @()

for ($i = 1; $i -le $Samples; $i++) {
    $marker = "latency-probe-$([guid]::NewGuid())"
    $startNs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000
    $sw = [Diagnostics.Stopwatch]::StartNew()
    powershell.exe -NoProfile -NonInteractive -Command "Write-Output '$marker' | Out-Null"

    $found = $null
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $query = "{host=`"vm1-win`", source=`"powershell`", event_id=`"4104`"} |= `"$marker`""
        try {
            $r = Invoke-RestMethod -Uri "$LokiUrl/loki/api/v1/query_range" -TimeoutSec 5 -Body @{
                query = $query; start = $startNs - 5000000000; limit = 1
            }
            if (@($r.data.result).Count -gt 0) { $found = [int]$sw.Elapsed.TotalMilliseconds; break }
        } catch { }
        Start-Sleep -Milliseconds 500
    }

    if ($null -ne $found) {
        Write-Host ('sample {0,2}: {1,6} ms' -f $i, $found)
        $results += $found
    } else {
        Write-Host ('sample {0,2}: NOT FOUND after {1} s' -f $i, $TimeoutSeconds) -ForegroundColor Red
        $results += $TimeoutSeconds * 1000
    }
}

$sorted = $results | Sort-Object
$p95 = $sorted[[math]::Ceiling(0.95 * $Samples) - 1]
$avg = [int](($results | Measure-Object -Average).Average)
$verdict = if ($p95 -le 60000) { 'PASS' } else { 'FAIL' }
Write-Host ("`nvm1-win  n={0}  min={1} ms  avg={2} ms  p95={3} ms  max={4} ms  -> BNF-01 {5}" -f `
    $Samples, $sorted[0], $avg, $p95, $sorted[-1], $verdict)
if ($verdict -eq 'FAIL') { exit 1 }
