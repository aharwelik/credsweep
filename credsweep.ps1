#!/usr/bin/env pwsh
<#
.SYNOPSIS
  credsweep - zero-dependency secret & cloud-key scanner (PowerShell edition).
.DESCRIPTION
  Scans a directory tree for leaked credentials, cloud keys, and private keys.
  Cross-platform (PowerShell 7+ on macOS/Linux/Windows). Offline by default.
  Author: Anthony Harwelik | MIT License
.PARAMETER Path
  Directory or file to scan. Default: current directory.
.PARAMETER Format
  Output format: table | json | sarif. Default: table.
.PARAMETER Entropy
  Also flag generic high-entropy secret assignments.
.PARAMETER ShowSecrets
  Do not redact matched secrets.
.PARAMETER NoFail
  Always exit 0 even when secrets are found.
.PARAMETER ExcludeDir
  Extra directory names to skip (array).
.EXAMPLE
  ./credsweep.ps1 . -Format json
.EXAMPLE
  ./credsweep.ps1 src -Entropy -Format sarif > r.sarif
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)] [string]$Path = ".",
  [ValidateSet("table", "json", "sarif")] [string]$Format = "table",
  [switch]$Entropy,
  [switch]$ShowSecrets,
  [switch]$NoFail,
  [string[]]$ExcludeDir = @()
)

$ErrorActionPreference = "Stop"
$Version = "1.0.0"

if (-not (Test-Path -LiteralPath $Path)) {
  Write-Error "credsweep: path not found: $Path"; exit 2
}

# rule: name, severity, ignoreCase, pattern
$Rules = @(
  @{ rule = "aws-access-key-id";        sev = "HIGH";     ic = $false; rx = 'AKIA[0-9A-Z]{16}' }
  @{ rule = "aws-secret-access-key";    sev = "CRITICAL"; ic = $true;  rx = 'aws_?(secret|sk)_?(access)?_?key["'' ]*[:=]["'' ]*[A-Za-z0-9/+=]{40}' }
  @{ rule = "gcp-api-key";              sev = "HIGH";     ic = $false; rx = 'AIza[0-9A-Za-z_\-]{35}' }
  @{ rule = "github-token";             sev = "HIGH";     ic = $false; rx = 'gh[pousr]_[0-9A-Za-z]{36,}' }
  @{ rule = "github-fine-grained-pat";  sev = "HIGH";     ic = $false; rx = 'github_pat_[0-9A-Za-z_]{60,}' }
  @{ rule = "slack-token";              sev = "HIGH";     ic = $false; rx = 'xox[baprs]-[0-9A-Za-z\-]{10,}' }
  @{ rule = "slack-webhook";            sev = "MEDIUM";   ic = $false; rx = 'https://hooks\.slack\.com/services/[A-Za-z0-9/]+' }
  @{ rule = "stripe-secret-key";        sev = "CRITICAL"; ic = $false; rx = 'sk_(live|test)_[0-9A-Za-z]{16,}' }
  @{ rule = "openai-key";               sev = "HIGH";     ic = $false; rx = 'sk-(proj-)?[A-Za-z0-9_\-]{20,}' }
  @{ rule = "anthropic-key";            sev = "HIGH";     ic = $false; rx = 'sk-ant-[A-Za-z0-9_\-]{20,}' }
  @{ rule = "npm-token";                sev = "HIGH";     ic = $false; rx = 'npm_[0-9A-Za-z]{36}' }
  @{ rule = "private-key-block";        sev = "CRITICAL"; ic = $false; rx = '-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----' }
  @{ rule = "jwt";                      sev = "MEDIUM";   ic = $false; rx = 'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}' }
  @{ rule = "azure-storage-conn";       sev = "CRITICAL"; ic = $true;  rx = 'AccountKey=[A-Za-z0-9/+=]{40,}' }
  @{ rule = "azure-client-secret";      sev = "HIGH";     ic = $true;  rx = 'client_?secret["'' ]*[:=]["'' ]*[A-Za-z0-9._~\-]{20,}' }
  @{ rule = "google-oauth-secret";      sev = "HIGH";     ic = $false; rx = 'GOCSPX-[A-Za-z0-9_\-]{20,}' }
)
$GenericRule = @{ rule = "generic-secret-assignment"; sev = "LOW"; ic = $true; rx = '(password|passwd|pwd|secret|token|api[_\-]?key)["'' ]*[:=]["'' ]*[A-Za-z0-9/+=_.\-]{12,}' }
if ($Entropy) { $Rules += $GenericRule }

$SkipDirs = @('.git', 'node_modules', 'vendor', 'dist', 'build', '.venv', 'venv',
  '.terraform', 'target', '.next', '.cache') + $ExcludeDir
$SkipDirRegex = '(^|/|\\)(' + (($SkipDirs | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')($|/|\\)'

function Get-ShannonEntropy([string]$s) {
  if ([string]::IsNullOrEmpty($s)) { return 0.0 }
  $freq = @{}; foreach ($c in $s.ToCharArray()) { $freq[$c] = ($freq[$c] + 1) }
  $n = $s.Length; $H = 0.0
  foreach ($k in $freq.Keys) { $p = $freq[$k] / $n; $H -= $p * [Math]::Log($p, 2) }
  return [Math]::Round($H, 2)
}

function Format-Redacted([string]$s) {
  if ($ShowSecrets) { return $s }
  if ($s.Length -le 8) { return '********' }
  return $s.Substring(0, 4) + '...****...' + $s.Substring($s.Length - 2)
}

# gather candidate files
$root = (Resolve-Path -LiteralPath $Path).Path
$files = if (Test-Path -LiteralPath $Path -PathType Leaf) { , (Get-Item -LiteralPath $Path) }
else {
  Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue |
  Where-Object { $_.FullName -notmatch $SkipDirRegex -and $_.Length -lt 5MB }
}

$findings = New-Object System.Collections.Generic.List[object]
foreach ($file in $files) {
  $lines = $null
  try { $lines = [System.IO.File]::ReadAllLines($file.FullName) } catch { continue }
  # skip likely-binary (NUL byte in first line)
  if ($lines.Count -gt 0 -and $lines[0].Contains([char]0)) { continue }
  for ($i = 0; $i -lt $lines.Count; $i++) {
    $text = $lines[$i]
    if ([string]::IsNullOrWhiteSpace($text)) { continue }
    foreach ($r in $Rules) {
      $opts = [System.Text.RegularExpressions.RegexOptions]::None
      if ($r.ic) { $opts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
      foreach ($m in [regex]::Matches($text, $r.rx, $opts)) {
        $tok = $m.Value
        if ($r.rule -eq 'generic-secret-assignment') {
          $val = ($tok -split '[:=]')[-1].Trim('"', "'", ' ')
          if ((Get-ShannonEntropy $val) -lt 3.5) { continue }
        }
        $rel = $file.FullName.Replace($root, '').TrimStart('/', '\')
        if ([string]::IsNullOrEmpty($rel)) { $rel = $file.Name }
        $findings.Add([pscustomobject]@{
            rule = $r.rule; severity = $r.sev; file = $rel; line = ($i + 1); match = $tok
          })
      }
    }
  }
}

$rank = @{ CRITICAL = 4; HIGH = 3; MEDIUM = 2; LOW = 1 }
$sorted = $findings | Sort-Object @{e = { $rank[$_.severity] }; Descending = $true }, file, line

switch ($Format) {
  "table" {
    if ($findings.Count -eq 0) {
      Write-Host "[OK] credsweep: no secrets found in $Path" -ForegroundColor Cyan
    }
    else {
      Write-Host ("credsweep {0} - {1} finding(s) in {2}`n" -f $Version, $findings.Count, $Path) -ForegroundColor Magenta
      foreach ($f in $sorted) {
        $col = if ($f.severity -in 'CRITICAL', 'HIGH') { 'Red' } else { 'Yellow' }
        Write-Host ("  {0,-8} " -f $f.severity) -ForegroundColor $col -NoNewline
        Write-Host ("{0}:{1}  " -f $f.file, $f.line) -ForegroundColor DarkGray -NoNewline
        Write-Host $f.rule -ForegroundColor Cyan
        Write-Host ("    " + (Format-Redacted $f.match)) -ForegroundColor DarkGray
      }
      Write-Host "`nTip: rotate any real key, add the file to .gitignore, rerun with -Entropy for deeper coverage."
    }
  }
  "json" {
    $out = [ordered]@{
      tool = "credsweep"; version = $Version; target = $Path; count = $findings.Count
      findings = @($sorted | ForEach-Object {
          [ordered]@{ rule = $_.rule; severity = $_.severity; file = $_.file; line = $_.line; match = (Format-Redacted $_.match) }
        })
    }
    $out | ConvertTo-Json -Depth 5
  }
  "sarif" {
    $results = @($sorted | ForEach-Object {
        $level = if ($_.severity -in 'CRITICAL', 'HIGH') { 'error' } else { 'warning' }
        [ordered]@{
          ruleId    = $_.rule; level = $level
          message   = [ordered]@{ text = "$($_.severity) secret detected ($($_.rule))" }
          locations = @([ordered]@{ physicalLocation = [ordered]@{
                artifactLocation = [ordered]@{ uri = $_.file }
                region           = [ordered]@{ startLine = $_.line }
              }
            })
        }
      })
    $sarif = [ordered]@{
      version = "2.1.0"; '$schema' = "https://json.schemastore.org/sarif-2.1.0.json"
      runs = @([ordered]@{
          tool = [ordered]@{ driver = [ordered]@{
              name = "credsweep"; version = $Version
              informationUri = "https://github.com/aharwelik/credsweep"; rules = @()
            }
          }
          results = $results
        })
    }
    $sarif | ConvertTo-Json -Depth 12
  }
}

if ($findings.Count -gt 0 -and -not $NoFail) { exit 1 }
exit 0
