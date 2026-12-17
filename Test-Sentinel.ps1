$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$tag = "sentinel-qa-" + [guid]::NewGuid().ToString('N')
function Invoke-SentinelDocker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker failed with exit code $LASTEXITCODE" }
}
try {
    Invoke-SentinelDocker version
    Invoke-SentinelDocker build -f backend/Dockerfile -t "${tag}-api" .
    Invoke-SentinelDocker run --rm -e SENTINEL_DB=/tmp/sentinel.db "${tag}-api" sh -ec "pip install -q -r requirements-test.txt && python -m unittest discover -s tests -v && python run_benchmark.py"
    Invoke-SentinelDocker build -f frontend/Dockerfile -t "${tag}-ui" .
    Invoke-SentinelDocker run --rm "${tag}-ui" npm run build
    Write-Host 'PASS - Docker builds, API tests and frontend compilation completed.'
} finally {
    try { docker image rm "${tag}-api" "${tag}-ui" 2>$null } catch { Write-Warning "Temporary image cleanup incomplete" }
}
