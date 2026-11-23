# Build SecureComm.exe (single file) for Windows.
# Run from the project root:  .\packaging\build_windows.ps1
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Test-Path '.venv')) {
    Write-Host '==> Creating virtual environment (.venv)'
    python -m venv .venv
}
$Py = Join-Path $Root '.venv\Scripts\python.exe'

Write-Host '==> Installing dependencies'
& $Py -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw 'pip upgrade failed' }
& $Py -m pip install -r requirements.txt pyinstaller
if ($LASTEXITCODE -ne 0) { throw 'pip install failed' }

Write-Host '==> Building SecureComm.exe with PyInstaller'
& $Py -m PyInstaller --noconfirm --distpath dist --workpath build packaging/SecureComm_windows.spec
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }

$Exe = Join-Path $Root 'dist\SecureComm.exe'
if (-not (Test-Path $Exe)) { throw "Build finished but $Exe was not produced" }

$SizeMB = [math]::Round((Get-Item $Exe).Length / 1MB, 1)
Write-Host "==> Done: $Exe ($SizeMB MB)"
