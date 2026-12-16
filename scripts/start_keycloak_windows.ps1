param(
    [int]$Port = 8080,
    [string]$BindHost = "127.0.0.1"
)

$ErrorActionPreference = "Stop"

if (-not $env:JAVA_HOME) {
    $jdk = Get-ChildItem "C:\Program Files\Java" -Directory -Filter "jdk*" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if ($jdk) { $env:JAVA_HOME = $jdk.FullName }
}

$envFile = if ($env:SECURERAG_ENV_FILE) { $env:SECURERAG_ENV_FILE } else { Join-Path $env:LOCALAPPDATA "SecureRag\.env" }
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) {
        if ($line -match '^\s*(KC_BOOTSTRAP_ADMIN_USERNAME|KC_BOOTSTRAP_ADMIN_PASSWORD)\s*=\s*(.+)$') {
            [Environment]::SetEnvironmentVariable($matches[1], $matches[2].Trim(), "Process")
        }
    }
}

$kcBat = Join-Path $env:LOCALAPPDATA "SecureRag\keycloak\keycloak-26.8.2\bin\kc.bat"
if (-not (Test-Path $kcBat)) {
    throw "Keycloak not found at $kcBat"
}

& $kcBat start-dev "--http-host=$BindHost" "--http-port=$Port" --import-realm
