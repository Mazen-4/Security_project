# build.ps1 - Turn the two GUI apps into single-file Windows .exe files with PyInstaller.
#
# Run from the secure_voice folder (the .venv is used automatically):
#     .\build.ps1
#
# Produces ONE .exe each (--onefile):
#     dist\SecureVoice.exe            <- run on Laptop A AND Laptop B (same app = either side)
#     dist\SecureVoiceAttacker.exe    <- run on Laptop C (asks for admin)
#
# Copy the single .exe to each laptop - no folder needed.
# Laptop C still needs Npcap installed; the .exe bundles scapy/pydivert/WinDivert.
# Note: the attacker exe still looks for yafu/hashcat in a 'tools' folder placed
# NEXT TO the .exe (config.BASE_DIR = the exe's own folder when frozen).

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot   # app.py / hacker_app.py are resolved from here, not the caller's folder
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }

Write-Host "Ensuring PyInstaller is installed..." -ForegroundColor Cyan
& $py -m pip install --quiet --disable-pip-version-check pyinstaller

# --- Laptop A / B : the secure voice messenger (app.py) ---
Write-Host "`nBuilding SecureVoice.exe (Laptop A / B)..." -ForegroundColor Cyan
& $py -m PyInstaller --noconfirm --clean --windowed --onefile `
    --name SecureVoice `
    --collect-all customtkinter `
    app.py

# --- Laptop C : the attacker console (hacker_app.py) ---
# --uac-admin  -> the .exe requests Administrator rights (needed for raw packets).
# scapy + pydivert are collected whole so the Npcap/WinDivert glue is bundled.
Write-Host "`nBuilding SecureVoiceAttacker.exe (Laptop C)..." -ForegroundColor Cyan
& $py -m PyInstaller --noconfirm --clean --windowed --onefile --uac-admin `
    --name SecureVoiceAttacker `
    --collect-all customtkinter `
    --collect-all scapy `
    --collect-all pydivert `
    hacker_app.py

Write-Host "`nDone." -ForegroundColor Green
Write-Host "  A / B ->  dist\SecureVoice.exe"
Write-Host "  C     ->  dist\SecureVoiceAttacker.exe"
Write-Host "Copy the single .exe to each laptop. Npcap must still be installed on C,"
Write-Host "and C needs a 'tools' folder (yafu/hashcat) next to SecureVoiceAttacker.exe."
