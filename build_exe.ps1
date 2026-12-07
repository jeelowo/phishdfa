#!/usr/bin/env pwsh
# Build the standalone Windows desktop executable.
#
#   powershell -ExecutionPolicy Bypass -File build_exe.ps1
#
# Output: dist\PhishDFA.exe

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m pip install -r requirements-desktop.txt
if ($LASTEXITCODE -ne 0) {
    throw "Dependency installation failed (exit code $LASTEXITCODE)."
}

# PyInstaller cannot replace the exe while an instance is running.  Fail with a
# clear message instead of printing "Built" for a stale file.
$Target = Join-Path $PSScriptRoot "dist\PhishDFA.exe"
if (Test-Path $Target) {
    try {
        Remove-Item $Target -Force -ErrorAction Stop
    } catch {
        throw "Close any running PhishDFA.exe, then run the build again. ($($_.Exception.Message))"
    }
}

python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name PhishDFA `
    --icon "assets\phishdfa.ico" `
    --collect-all webview `
    --add-data "templates;templates" `
    --add-data "static;static" `
    desktop.py

if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed (exit code $LASTEXITCODE)."
}

Write-Host ""
Write-Host "Built: $PSScriptRoot\dist\PhishDFA.exe"
