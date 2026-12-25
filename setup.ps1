# ==================================================================
#   SecureIoT Trap SaaS - Production Setup Script                 
#   Usage: .\setup.ps1                                         
# ==================================================================

$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot

Write-Host ""
Write-Host "  =======================================================" -ForegroundColor Cyan
Write-Host "      SecureIoT Trap SaaS - Production Setup          " -ForegroundColor Cyan
Write-Host "  =======================================================" -ForegroundColor Cyan
Write-Host ""

# -- Check Docker --------------------------------------------------------------
Write-Host "  Checking Docker..." -ForegroundColor Yellow
try {
    docker version | Out-Null
    Write-Host "  [OK] Docker is running" -ForegroundColor Green
} catch {
    Write-Host "  [ERROR] Docker Desktop is not running. Please start it first." -ForegroundColor Red
    exit 1
}

# -- Generate .env if missing --------------------------------------------------
$envFile = Join-Path $ProjectDir ".env"
if (-not (Test-Path $envFile)) {
    Write-Host ""
    Write-Host "  [INFO] Generating .env with secure random secrets..." -ForegroundColor Yellow

    $dbPass     = -join ((65..90) + (97..122) + (48..57) | Get-Random -Count 24 | ForEach-Object {[char]$_})
    $redisPass  = -join ((65..90) + (97..122) + (48..57) | Get-Random -Count 24 | ForEach-Object {[char]$_})
    $jwtBytes = New-Object byte[] 64
    $hpBytes  = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RNGCryptoServiceProvider]::Create()
    $rng.GetBytes($jwtBytes)
    $rng.GetBytes($hpBytes)
    $jwtSecret = [System.BitConverter]::ToString($jwtBytes).Replace("-","")
    $hpSecret  = [System.BitConverter]::ToString($hpBytes).Replace("-","")

    $envContent = @(
        "POSTGRES_DB=secureiot",
        "POSTGRES_USER=secureiot",
        "POSTGRES_PASSWORD=$dbPass",
        "REDIS_PASSWORD=$redisPass",
        "JWT_SECRET=$jwtSecret",
        "HONEYPOT_SECRET=$hpSecret",
        "ENVIRONMENT=production",
        "ALLOWED_ORIGINS=http://localhost,https://localhost"
    )
    $envContent | Set-Content $envFile -Encoding ASCII

    Write-Host "  [OK] .env created with secure random passwords" -ForegroundColor Green
    Write-Host "  [WARN] Save these credentials - they are NOT recoverable!" -ForegroundColor Yellow
} else {
    Write-Host "  [OK] .env already exists - skipping generation" -ForegroundColor Green
}

# -- Generate self-signed TLS cert (dev/demo) ----------------------------------
$certDir = Join-Path $ProjectDir "nginx\certs"
if (-not (Test-Path (Join-Path $certDir "cert.pem"))) {
    Write-Host ""
    Write-Host "  [INFO] Generating self-signed TLS certificate..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $certDir | Out-Null
    try {
        # Requires OpenSSL in PATH (bundled with Git for Windows)
        openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes `
            -keyout "$certDir\key.pem" `
            -out    "$certDir\cert.pem" `
            -subj "/CN=localhost/O=SecureIoT/C=TR" 2>$null
        Write-Host "  [OK] TLS certificate generated" -ForegroundColor Green
    } catch {
        Write-Host "  [WARN] OpenSSL not found. Create certs manually:" -ForegroundColor Yellow
        Write-Host "      nginx\certs\cert.pem" -ForegroundColor White
        Write-Host "      nginx\certs\key.pem" -ForegroundColor White
    }
} else {
    Write-Host "  [OK] TLS certificates already exist" -ForegroundColor Green
}

# -- Build and start -----------------------------------------------------------
Write-Host ""
Write-Host "  [INFO] Building Docker images and starting services..." -ForegroundColor Green
Write-Host ""
Set-Location $ProjectDir
docker compose up --build -d

Write-Host ""
Write-Host "  ======================================================" -ForegroundColor Cyan
Write-Host "  [OK] SecureIoT Trap SaaS is running!" -ForegroundColor Green
Write-Host ""
Write-Host "  Dashboard:  http://localhost/dashboard" -ForegroundColor Cyan
Write-Host "  API Docs:   (disabled in production)" -ForegroundColor DarkGray
Write-Host "  Health:     http://localhost/health" -ForegroundColor Cyan
Write-Host ""
Write-Host "  First-Time Setup:" -ForegroundColor Yellow
Write-Host "     1. Register your tenant:" -ForegroundColor White
Write-Host "        POST http://localhost/auth/register" -ForegroundColor Gray
Write-Host "     2. Copy the JWT token from the response" -ForegroundColor White
Write-Host "     3. Open Dashboard -> paste token in settings" -ForegroundColor White
Write-Host ""
Write-Host "  Useful commands:" -ForegroundColor Yellow
Write-Host "     docker compose logs -f api      # API logs" -ForegroundColor Gray
Write-Host "     docker compose logs -f honeypot # Honeypot logs" -ForegroundColor Gray
Write-Host "     docker compose down             # Stop all" -ForegroundColor Gray
Write-Host "     docker compose ps               # Status" -ForegroundColor Gray
Write-Host "  ======================================================" -ForegroundColor Cyan
Write-Host ""
