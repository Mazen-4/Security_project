# build.ps1 - Turn the two GUI apps into Windows .exe files with PyInstaller.
#
# Run from the secure_voice folder (the .venv is used automatically):
#     .\build.ps1
#
# Produces:
#     dist\SecureVoice\SecureVoice.exe                   <- run on Laptop A and B
#     dist\SecureVoiceAttacker\SecureVoiceAttacker.exe   <- run on Laptop C (asks for admin)
#
# Copy the WHOLE folder (not just the .exe) to each laptop.
# Laptop C still needs Npcap installed; the .exe bundles scapy/pydivert/WinDivert.

$ErrorActionPreference = "Stop"
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }

Write-Host "Ensuring PyInstaller is installed..." -ForegroundColor Cyan
& $py -m pip install --quiet --disable-pip-version-check pyinstaller

# --- Laptop A / B : the secure voice messenger (app.py) ---
Write-Host "`nBuilding SecureVoice.exe (Laptop A / B)..." -ForegroundColor Cyan
& $py -m PyInstaller --noconfirm --clean --windowed `
    --name SecureVoice `
    --collect-all customtkinter `
    app.py

# --- Laptop C : the attacker console (hacker_app.py) ---
# --uac-admin  -> the .exe requests Administrator rights (needed for raw packets).
# scapy + pydivert are collected whole so the Npcap/WinDivert glue is bundled.
Write-Host "`nBuilding SecureVoiceAttacker.exe (Laptop C)..." -ForegroundColor Cyan
& $py -m PyInstaller --noconfirm --clean --windowed --uac-admin `
    --name SecureVoiceAttacker `
    --collect-all customtkinter `
    --collect-all scapy `
    --collect-all pydivert `
    hacker_app.py

Write-Host "`nDone." -ForegroundColor Green
Write-Host "  A / B ->  dist\SecureVoice\SecureVoice.exe"
Write-Host "  C     ->  dist\SecureVoiceAttacker\SecureVoiceAttacker.exe"
Write-Host "Copy the WHOLE folder to each laptop. Npcap must still be installed on C."
