<#
Windows (PowerShell) equivalent of scripts/install.sh.
Links every skills\* directory into an agent's skills directory using
directory junctions (no admin rights or Developer Mode needed), so `git pull`
updates all installed skills at once.

Usage:
  scripts\install.ps1 -Agent claude,codex [-Uninstall]
  scripts\install.ps1 -Target C:\path\to\skills [-Uninstall]
Agents: claude, codex, copilot, cursor
#>
param(
  [ValidateSet('claude', 'codex', 'copilot', 'cursor')][string[]]$Agent = @(),
  [string[]]$Target = @(),
  [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$dirs = @{
  claude  = '.claude\skills'
  codex   = '.agents\skills'
  copilot = '.copilot\skills'
  cursor  = '.cursor\skills'
}
$targets = @($Target) + @($Agent | ForEach-Object { Join-Path $HOME $dirs[$_] })
if ($targets.Count -eq 0) { Get-Help $PSCommandPath; exit 2 }

foreach ($t in $targets) {
  foreach ($skill in Get-ChildItem -Directory (Join-Path $repo 'skills')) {
    $link = Join-Path $t $skill.Name
    $item = Get-Item $link -Force -ErrorAction SilentlyContinue
    $isLink = $item -and $item.LinkType
    if ($Uninstall) {
      if ($isLink -and ($item.Target -contains $skill.FullName)) {
        $item.Delete(); Write-Host "removed $link"
      }
    } else {
      if ($item -and -not $isLink) { Write-Warning "skip $link (exists and is not a link)"; continue }
      if ($isLink) { $item.Delete() }
      New-Item -ItemType Directory -Force $t | Out-Null
      New-Item -ItemType Junction -Path $link -Target $skill.FullName | Out-Null
      Write-Host "linked $link"
    }
  }
}
