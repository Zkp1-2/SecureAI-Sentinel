param(
    [ValidateSet('Start', 'Account', 'Enroll', 'Stop', 'Check')]
    [string]$Action = 'Start',
    [ValidatePattern('^[a-z][a-z0-9-]{1,31}$')]
    [string]$Team = 'default',
    [ValidatePattern('^[A-Za-z0-9_.][A-Za-z0-9_.-]{1,49}$')]
    [string]$AccountName = 'admin'
)
$ErrorActionPreference = 'Stop'
$bin = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin'
$docker = if (Get-Command docker.exe -ErrorAction SilentlyContinue) {
    (Get-Command docker.exe).Source
} else { Join-Path $bin 'docker.exe' }

Push-Location $PSScriptRoot
try {
    if (!(Test-Path .env)) { Copy-Item .env.example .env }
    if (!(Select-String -Path .env -Pattern '^SENTINEL_MFA_KEY=' -Quiet)) {
        $raw = New-Object byte[] 32
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($raw) } finally { $rng.Dispose() }
        $key = [BitConverter]::ToString($raw).Replace('-', '')
        Add-Content -Path .env -Value ([Environment]::NewLine + 'SENTINEL_MFA_KEY=' + $key) -Encoding ASCII
    }
    if (!(Select-String -Path .env -Pattern '^VECTOR_PASSWORD=[a-fA-F0-9]{32,}$' -Quiet)) {
        if (Select-String -Path .env -Pattern '^VECTOR_PASSWORD=' -Quiet) {
            throw 'Use a hexadecimal VECTOR_PASSWORD of at least 32 characters in .env.'
        }
        $secret = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
        Add-Content -Path .env -Value ([Environment]::NewLine + 'VECTOR_PASSWORD=' + $secret) -Encoding ASCII
    }
    # Separate extracted copies must not reuse a database with a different password.
    $id = Select-String -Path .env -Pattern '^SENTINEL_INSTANCE=([a-f0-9]{12})$'
    if (!$id) {
        $instance = [guid]::NewGuid().ToString('N').Substring(0,12)
        Add-Content -Path .env -Value ([Environment]::NewLine + 'SENTINEL_INSTANCE=' + $instance) -Encoding ASCII
    } else {
        $instance = $id[0].Matches[0].Groups[1].Value
    }
    $stack = @('compose', '-p', "sentinel-v5-$instance", '-f', 'docker-compose.yml', '-f', 'compose.ai.yml')
    if ($env:SENTINEL_METRICS_TOKEN) {
        if ($env:SENTINEL_METRICS_TOKEN.Length -lt 32) { throw 'Use at least 32 characters for the monitoring token.' }
        $stack += @('-f', 'compose.monitor.yml')
    }
    switch ($Action) {
        'Check'   { & $docker @stack config --quiet }
        'Start'   { & $docker @stack up -d --build --wait }
        'Account' { & $docker @stack exec backend python create_user.py $AccountName admin --team $Team }
        'Enroll'  { & $docker @stack exec backend python enroll_mfa.py $AccountName --team $Team }
        'Stop'    { & $docker @stack down --remove-orphans }
    }
    if ($LASTEXITCODE) { throw "Compose action failed ($LASTEXITCODE)." }
    if ($Action -eq 'Start') {
        Write-Host 'Workspace http://127.0.0.1:5173'
        Write-Host 'For a new workspace, run .\Start-Sentinel.ps1 Account once.'
    }
} finally {
    Pop-Location
}
