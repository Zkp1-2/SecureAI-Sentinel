param(
    [ValidateSet('Start', 'Account', 'Stop', 'Check')]
    [string]$Action = 'Start'
)
$ErrorActionPreference = 'Stop'
$bin = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin'
$docker = if (Get-Command docker.exe -ErrorAction SilentlyContinue) {
    (Get-Command docker.exe).Source
} else { Join-Path $bin 'docker.exe' }

Push-Location $PSScriptRoot
try {
    if (!(Test-Path .env)) { Copy-Item .env.example .env }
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
    switch ($Action) {
        'Check'   { & $docker @stack config --quiet }
        'Start'   { & $docker @stack up -d --build --wait }
        'Account' { & $docker @stack exec backend python create_user.py admin admin }
        'Stop'    { & $docker @stack down }
    }
    if ($LASTEXITCODE) { throw "Compose action failed ($LASTEXITCODE)." }
    if ($Action -eq 'Start') {
        Write-Host 'Workspace http://127.0.0.1:5173'
        Write-Host 'For a new workspace, run .\Start-Sentinel.ps1 Account once.'
    }
} finally {
    Pop-Location
}
