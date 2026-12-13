param(
    [ValidateSet("antigravity", "claude", "gemini", "cursor")]
    [string]$Target = "antigravity",
    [switch]$BootstrapModels,
    [switch]$Multilingual,
    [switch]$Onnx
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

Write-Host "Installing SkillGuard v1.1.0 from $RepoRoot for target: $Target"
python -m pip install --quiet PyYAML

if ($Target -eq "antigravity") {
    $Dest = Join-Path $env:USERPROFILE ".gemini\config\plugins\skillguard"
    New-Item -ItemType Directory -Force -Path (Split-Path $Dest) | Out-Null
    if (Test-Path $Dest) { Remove-Item -Recurse -Force $Dest }
    Copy-Item -Recurse -Force $RepoRoot $Dest
    Write-Host "[OK] Installed Antigravity plugin -> $Dest"
} elseif ($Target -eq "claude") {
    Write-Host "[INFO] Run: claude plugin install $RepoRoot"
} elseif ($Target -eq "gemini") {
    Write-Host "[INFO] Run: gemini extensions install $RepoRoot"
} elseif ($Target -eq "cursor") {
    $McpPath = Join-Path $env:USERPROFILE ".cursor\mcp.json"
    Write-Host "[INFO] Register skillguard_engine in $McpPath pointing to python -B -m skillguard.mcp_server (cwd=$RepoRoot)"
}

if ($BootstrapModels -or $Multilingual) {
    $Profile = if ($Multilingual) { "multilingual" } else { "standard" }
    $ArgsList = @("$RepoRoot\scripts\bootstrap_models.py", "--profile", $Profile)
    if ($Onnx) { $ArgsList += "--onnx" }
    python @ArgsList
}
