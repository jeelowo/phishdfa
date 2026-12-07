#!/usr/bin/env pwsh
# Build the standalone Windows desktop executable.
#
#   powershell -ExecutionPolicy Bypass -File build_exe.ps1
#
# Output: dist\PhishDFA.exe

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m pip install -r requirements-desktop.txt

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

Write-Host ""
Write-Host "Built: $PSScriptRoot\dist\PhishDFA.exe"
