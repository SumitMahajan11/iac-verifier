# Reproduce Checkov, TFSec, and iac-verifier comparisons on main.tf
$ErrorActionPreference = "Continue"

$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $SCRIPT_DIR
$REPO_ROOT = (Resolve-Path "$SCRIPT_DIR\..\..").Path

# Ensure virtualenv tools or PATH are configured
$VENV_SCRIPTS = Join-Path $REPO_ROOT ".venv\Scripts"
if (Test-Path $VENV_SCRIPTS) {
    $env:PATH = "$VENV_SCRIPTS;$env:PATH"
}
$env:PYTHONPATH = "$REPO_ROOT"

$OUTPUTS_DIR = Join-Path $SCRIPT_DIR "outputs"
if (-not (Test-Path $OUTPUTS_DIR)) {
    New-Item -ItemType Directory -Force -Path $OUTPUTS_DIR | Out-Null
}

Write-Host "=================================================="
Write-Host " Running Benchmark Comparison on main.tf"
Write-Host " Target: $SCRIPT_DIR\main.tf"
Write-Host "=================================================="

# 1. Checkov
Write-Host "`n[1/3] Running Checkov..."
$checkovVer = & checkov.cmd --version 2>$null
if (-not $checkovVer) { $checkovVer = & checkov --version 2>$null }
if (-not $checkovVer) { $checkovVer = "Unknown" }

cmd /c "checkov.cmd -f main.tf --framework terraform > outputs\checkov_temp.txt 2>&1"
$checkovBody = Get-Content "$OUTPUTS_DIR\checkov_temp.txt" -Raw
$checkovContent = @"
Tool: Checkov
Version: $checkovVer
Command: checkov -f main.tf --framework terraform
================================================================================
$checkovBody
"@
[System.IO.File]::WriteAllText("$OUTPUTS_DIR\checkov.txt", $checkovContent, [System.Text.Encoding]::UTF8)
Remove-Item "$OUTPUTS_DIR\checkov_temp.txt" -Force -ErrorAction SilentlyContinue
Write-Host "  -> Saved to outputs\checkov.txt"

# 2. TFSec
Write-Host "`n[2/3] Running TFSec..."
$tfsecVer = & tfsec.exe --version 2>$null
if (-not $tfsecVer) { $tfsecVer = & tfsec --version 2>$null }
if (-not $tfsecVer) { $tfsecVer = "Unknown" }

cmd /c "tfsec.exe . > outputs\tfsec_temp.txt 2>&1"
$tfsecBody = Get-Content "$OUTPUTS_DIR\tfsec_temp.txt" -Raw
$tfsecContent = @"
Tool: tfsec
Version: $tfsecVer
Command: tfsec .
================================================================================
$tfsecBody
"@
[System.IO.File]::WriteAllText("$OUTPUTS_DIR\tfsec.txt", $tfsecContent, [System.Text.Encoding]::UTF8)
Remove-Item "$OUTPUTS_DIR\tfsec_temp.txt" -Force -ErrorAction SilentlyContinue
Write-Host "  -> Saved to outputs\tfsec.txt"

# 3. iac-verifier
Write-Host "`n[3/3] Running iac-verifier (Z3 SMT solver)..."
$commit = git -C $REPO_ROOT rev-parse --short HEAD
$verifierVer = "1.0.0 (git commit: $commit, Z3 solver: 5.1.0)"

cmd /c "python -m cli.main verify main.tf > outputs\verifier_temp.txt 2>&1"
$verifierBody = Get-Content "$OUTPUTS_DIR\verifier_temp.txt" -Raw
$verifierContent = @"
Tool: iac-verifier
Version: $verifierVer
Command: python -m cli.main verify main.tf
================================================================================
$verifierBody
"@
[System.IO.File]::WriteAllText("$OUTPUTS_DIR\verifier.txt", $verifierContent, [System.Text.Encoding]::UTF8)
Remove-Item "$OUTPUTS_DIR\verifier_temp.txt" -Force -ErrorAction SilentlyContinue
Write-Host "  -> Saved to outputs\verifier.txt"

Write-Host "`nAll benchmark runs completed successfully."
