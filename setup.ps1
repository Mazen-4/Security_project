# setup.ps1 - one-time setup for the Advanced version on a new Windows laptop.
#
# Run it from a normal PowerShell window (double-clicking may not work):
#     cd "d:\MSA\Semester 7\Security\Security Project\advanced-version"
#     powershell -ExecutionPolicy Bypass -File .\setup.ps1
#
# It makes the Python virtual environment, installs the packages, and downloads
# yafu (needed by Laptop C to break the RSA key). hashcat is optional and large,
# so it is NOT downloaded here - see tools\README.md if you want it.

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # much faster downloads (no progress bar)

$root  = $PSScriptRoot
$code  = Join-Path $root "secure_voice"
$tools = Join-Path $root "tools"

Write-Host "== Advanced version setup ==" -ForegroundColor Cyan

# 1. Virtual environment + Python packages
Set-Location $code
if (-not (Test-Path ".venv")) {
    Write-Host "Creating virtual environment (.venv) ..."
    python -m venv .venv
}
Write-Host "Installing Python packages from requirements.txt ..."
& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip -q
& ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt

# 2. yafu (Laptop C uses it to factor the tiny RSA key)
New-Item -ItemType Directory -Force -Path $tools | Out-Null
$yafu = Join-Path $tools "yafu.exe"
if (-not (Test-Path $yafu)) {
    Write-Host "Downloading yafu (for the RSA break) ..."
    $url = "https://github.com/bbuhrow/yafu/releases/download/v3.1.9/yafu-windows-generic.exe"
    Invoke-WebRequest -Uri $url -OutFile $yafu
    Write-Host "  saved tools\yafu.exe"
}

Write-Host ""
Write-Host "Setup done." -ForegroundColor Green
Write-Host ""
Write-Host "Next:" -ForegroundColor Cyan
Write-Host "  cd secure_voice; .\.venv\Scripts\activate"
Write-Host "  A and B:    python app.py Alice    /    python app.py Bob"
Write-Host "  Attacker C: run PowerShell as Administrator, then  python hacker_app.py"
Write-Host ""
Write-Host "Laptop C extras:"
Write-Host "  * Install Npcap (https://npcap.com) for the real ARP attack."
Write-Host "  * Voice clone (before the demo): set ELEVENLABS_API_KEY, then"
Write-Host "      python voice_clone.py sample.wav ""the fake sentence"""
Write-Host "  * hashcat (optional show-piece): unzip into tools\  (see tools\README.md)"
