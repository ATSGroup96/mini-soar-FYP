<#
  FYP-1 evaluation folder: one-time setup (Windows, PowerShell).

  Re-uses what the main project folder already has, so NOTHING is downloaded,
  installed or trained again:
    .venv                  -> Python packages (torch, nmap, ...)
    tools                  -> Nuclei + NetExec
    data                   -> intel.sqlite (NVD/KEV/EPSS) + trained ML model
    audit                  -> the same hash-chained audit log
    dashboard\node_modules -> Next.js packages
  These become Windows "junctions" (folder shortcuts; no admin rights needed).
  .env is COPIED (its contents are never printed).

  Usage (inside this folder):
    powershell -ExecutionPolicy Bypass -File .\setup-fyp1.ps1
    powershell -ExecutionPolicy Bypass -File .\setup-fyp1.ps1 -Main "F:\path\to\mini-soar-FYP"

  Nothing is deleted. If the clone already has a real "data" folder (git puts the
  2 model files there), it is renamed to "data.from-git" before the junction is made.
  Only ONE of the two folders may run at a time (same ports 3000/8000, same data).
#>
param(
  [string]$Main = (Join-Path (Split-Path $PSScriptRoot -Parent) "mini-soar-FYP")
)
$ErrorActionPreference = "Stop"
$Here = $PSScriptRoot
function Ok($m)   { Write-Host "  [ok] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  [!]  $m" -ForegroundColor Yellow }
function Bad($m)  { Write-Host "  [x]  $m" -ForegroundColor Red }

$Main = (Resolve-Path $Main -ErrorAction SilentlyContinue).Path
if (-not $Main -or -not (Test-Path (Join-Path $Main "start-native.ps1"))) {
  Bad "Main project folder not found. Run again with -Main ""<path to mini-soar-FYP>"""; exit 1
}
if ($Main -eq $Here) { Bad "-Main points to this folder itself"; exit 1 }
Write-Host "Main folder : $Main"
Write-Host "This folder : $Here"

function Is-Junction($p) {
  $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
  return ($i -and ($i.Attributes -band [IO.FileAttributes]::ReparsePoint))
}

function Link($rel, [switch]$RenameIfReal) {
  $src = Join-Path $Main $rel
  $dst = Join-Path $Here $rel
  if (-not (Test-Path -LiteralPath $src)) { Warn "$rel not in the main folder (skipped)"; return }
  if (Is-Junction $dst) { Ok "$rel already linked"; return }
  if (Test-Path -LiteralPath $dst) {
    $empty = -not (Get-ChildItem -LiteralPath $dst -Force -ErrorAction SilentlyContinue)
    if ($empty) {
      Remove-Item -LiteralPath $dst -Force          # empty folder only
    } elseif ($RenameIfReal) {
      $bak = "$dst.from-git"
      if (Test-Path -LiteralPath $bak) { Bad "$rel exists and $rel.from-git too: sort it out by hand"; return }
      Rename-Item -LiteralPath $dst -NewName (Split-Path $bak -Leaf)
      Warn "$rel renamed to $rel.from-git (nothing deleted)"
    } else {
      Warn "$rel already exists here as a real folder (skipped, nothing changed)"; return
    }
  }
  $parent = Split-Path $dst -Parent
  if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
  New-Item -ItemType Junction -Path $dst -Target $src | Out-Null
  Ok "$rel -> $src"
}

Link ".venv"
Link "tools"
Link "data" -RenameIfReal
Link "audit"
Link "dashboard\node_modules"

$envSrc = Join-Path $Main ".env"
$envDst = Join-Path $Here ".env"
if (Test-Path $envDst) { Ok ".env already here (not changed)" }
elseif (Test-Path $envSrc) { Copy-Item $envSrc $envDst; Ok ".env copied (contents not shown)" }
else { Warn ".env missing in the main folder too: copy .env.example to .env and fill it" }

Write-Host ""
Write-Host "Done. Next:" -ForegroundColor Cyan
Write-Host "  1) Stop the main folder if it runs:   (in the main folder)  .\run.bat stop"
Write-Host "  2) Start this one:                    .\run.bat start"
Write-Host "     The first start builds this dashboard once (a few minutes, no download)."
