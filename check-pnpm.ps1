#Requires -Version 5.1
# ============================================================================
# Axios Supply Chain Attack — Detection Script (Windows) — pnpm edition
# Multi-project scanner: runs checks across all subdirectories
# ============================================================================
# Checks if your system was affected by the axios@1.14.1 / axios@0.30.4
# supply chain attack that dropped a cross-platform RAT via plain-crypto-js.
#
# Usage:
#   .\check-pnpm.ps1                    # scan all subdirs in current directory
#   .\check-pnpm.ps1 -RootDir C:\path   # scan all subdirs in given directory
#
# Source: StepSecurity, Socket.dev, GitHub Issue #10604, NetworkChuck axios-attack-guide
# ============================================================================

param(
    [string]$RootDir = "."
)

$ErrorActionPreference = "Continue"
$GlobalFound = 0
$RootDir = (Resolve-Path -LiteralPath $RootDir).Path

$PnpmStore = $null
if (Get-Command pnpm -ErrorAction SilentlyContinue) {
    $PnpmStore = (pnpm store path 2>$null).Trim()
    if (-not $PnpmStore) { $PnpmStore = $null }
}

$Projects = @()
Get-ChildItem -LiteralPath $RootDir -Directory -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {
    $pkg = Join-Path $_.FullName "package.json"
    if (Test-Path -LiteralPath $pkg) {
        $Projects += $_.FullName
    }
}

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  Axios Supply Chain Attack - Detection" -ForegroundColor Cyan
Write-Host "  (pnpm edition — multi-project)" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Scan root : $RootDir"
Write-Host "  pnpm store: $(if ($PnpmStore) { $PnpmStore } else { 'not found' })"
Write-Host "  Projects  : $($Projects.Count) found"
Write-Host ""
Write-Host "  ── Versi terdeteksi di perangkat ──"
$os = [System.Environment]::OSVersion.VersionString
$arch = [System.Environment]::Is64BitOperatingSystem
Write-Host "    OS        : Windows ($os) (64-bit: $arch)"
if (Get-Command node -ErrorAction SilentlyContinue) {
    Write-Host "    Node.js   : $((node --version).Trim())"
} else {
    Write-Host "    Node.js   : (tidak terpasang / tidak di PATH)"
}
if (Get-Command pnpm -ErrorAction SilentlyContinue) {
    Write-Host "    pnpm      : $((pnpm --version).Trim())"
} else {
    Write-Host "    pnpm      : (tidak terpasang / tidak di PATH)"
}
Write-Host ""

if ($Projects.Count -eq 0) {
    Write-Host "  No Node.js projects (package.json) found in $RootDir"
    exit 0
}

# ── Global checks ────────────────────────────────────────────────────────────

Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Cyan
Write-Host "  GLOBAL CHECKS" -ForegroundColor Cyan
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Cyan

Write-Host ""
Write-Host "[G1] Checking pnpm global store for malicious package..." -ForegroundColor Yellow
if ($PnpmStore -and (Test-Path -LiteralPath $PnpmStore)) {
    $storeHits = Get-ChildItem -LiteralPath $PnpmStore -Recurse -Depth 4 -Directory -Filter "plain-crypto-js" -ErrorAction SilentlyContinue | Select-Object -First 3
    if ($storeHits) {
        Write-Host "  !! AFFECTED: plain-crypto-js found in pnpm store" -ForegroundColor Red
        $storeHits | ForEach-Object { Write-Host "  $($_.FullName)" -ForegroundColor Red }
        $GlobalFound = 1
    } else {
        Write-Host "  OK: plain-crypto-js not in pnpm store" -ForegroundColor Green
    }
} else {
    Write-Host "  SKIP: pnpm store path not found"
}

Write-Host ""
Write-Host "[G2] Checking for RAT artifacts on disk..." -ForegroundColor Yellow
$ratFound = $false
# WSL/Git Bash may expose /tmp
if (Test-Path -LiteralPath "/tmp/ld.py") {
    Write-Host "  !! CRITICAL: Linux RAT found at /tmp/ld.py" -ForegroundColor Red
    Get-Item -LiteralPath "/tmp/ld.py" | Format-List
    $ratFound = $true
}
$winLd = Join-Path $env:TEMP "ld.py"
if (Test-Path -LiteralPath $winLd) {
    Write-Host "  !! CRITICAL: Possible RAT found at $winLd" -ForegroundColor Red
    Get-Item -LiteralPath $winLd | Format-List
    $ratFound = $true
}
# Windows RAT: wt.exe in ProgramData (see theNetworkChuck/axios-attack-guide IOCs)
$wtPath = Join-Path $env:PROGRAMDATA "wt.exe"
if (Test-Path -LiteralPath $wtPath) {
    Write-Host "  !! CRITICAL: Windows RAT found at $wtPath" -ForegroundColor Red
    Get-Item -LiteralPath $wtPath | Format-List Name, Length, LastWriteTime
    $ratFound = $true
} else {
    Write-Host "  OK: wt.exe not found in ProgramData" -ForegroundColor Green
}
$vbsPath = Join-Path $env:TEMP "6202033.vbs"
$ps1Payload = Join-Path $env:TEMP "6202033.ps1"
if ((Test-Path -LiteralPath $vbsPath) -or (Test-Path -LiteralPath $ps1Payload)) {
    Write-Host "  !! WARNING: Temp payload files found (6202033.vbs / 6202033.ps1)" -ForegroundColor Red
    $ratFound = $true
} else {
    Write-Host "  OK: No temp payload files (6202033.vbs / .ps1)" -ForegroundColor Green
}
$runPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
)
foreach ($rp in $runPaths) {
    if (-not (Test-Path -LiteralPath $rp)) { continue }
    $props = Get-ItemProperty -LiteralPath $rp -ErrorAction SilentlyContinue
    if ($null -ne $props.MicrosoftUpdate -and "$($props.MicrosoftUpdate)".Trim().Length -gt 0) {
        Write-Host "  !! CRITICAL: Suspicious Run key 'MicrosoftUpdate' at $rp" -ForegroundColor Red
        Write-Host "  $($props.MicrosoftUpdate)" -ForegroundColor Red
        $ratFound = $true
    }
}
if (-not $ratFound) {
    Write-Host "  OK: No other RAT indicators (Run keys, cross-platform paths)" -ForegroundColor Green
} else {
    $GlobalFound = 1
}

Write-Host ""
Write-Host "[G3] Checking for C2 network connections..." -ForegroundColor Yellow
$c2 = netstat -an 2>$null | Select-String "142.11.206.73"
if ($c2) {
    Write-Host "  !! CRITICAL: Active connection to C2 server (142.11.206.73)" -ForegroundColor Red
    $c2 | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    $GlobalFound = 1
} else {
    Write-Host "  OK: No active C2 connections (netstat)" -ForegroundColor Green
}
Write-Host "  (DNS log scan skipped on Windows; check Defender / DNS logs manually for sfrclak.com)"

# ── Per-project checks ───────────────────────────────────────────────────────

$ProjectResults = @()

foreach ($ProjectDir in $Projects) {
    $ProjectName = Split-Path -Leaf $ProjectDir
    $ProjectFound = 0

    Write-Host ""
    Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Cyan
    Write-Host "  PROJECT: $ProjectName" -ForegroundColor Cyan
    Write-Host "  PATH   : $ProjectDir" -ForegroundColor Cyan
    Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Cyan

    Write-Host ""
    Write-Host "  [1/4] Checking installed axios version (pnpm)..." -ForegroundColor Yellow
    if (Get-Command pnpm -ErrorAction SilentlyContinue) {
        $listOut = pnpm list axios --dir $ProjectDir --depth 0 2>$null | Out-String
        if (-not $listOut -or $listOut -notmatch "axios@") {
            $listOut = pnpm list axios --dir $ProjectDir --depth 3 2>$null | Out-String
        }
        $m = [regex]::Match($listOut, "axios@([0-9][^\s\|\)\r\n]*)")
        if ($m.Success) {
            Write-Host "    Terdeteksi  : axios@$($m.Groups[1].Value)"
        } else {
            Write-Host "    Terdeteksi  : axios tidak terdaftar (belum install / bukan dependency langsung terlihat)"
        }
        $axiosVer = pnpm list axios --dir $ProjectDir 2>$null | Out-String
        if ($axiosVer -match "1\.14\.1|0\.30\.4") {
            Write-Host "    !! AFFECTED: axios compromised version found in tree" -ForegroundColor Red
            $ProjectFound = 1
        } else {
            Write-Host "    OK: No compromised axios version installed" -ForegroundColor Green
        }
    } else {
        Write-Host "    SKIP: pnpm not found"
    }

    Write-Host ""
    Write-Host "  [2/4] Checking lockfile..." -ForegroundColor Yellow
    $lockfile = $null
    foreach ($name in @("pnpm-lock.yaml", "package-lock.json", "yarn.lock")) {
        $p = Join-Path $ProjectDir $name
        if (Test-Path -LiteralPath $p) { $lockfile = $p; break }
    }
    if ($lockfile) {
        $content = Get-Content -LiteralPath $lockfile -Raw -ErrorAction SilentlyContinue
        if ($content -match "1\.14\.1|0\.30\.4|plain-crypto-js") {
            $lines = Select-String -LiteralPath $lockfile -Pattern "1\.14\.1|0\.30\.4|plain-crypto-js" | Select-Object -First 5
            Write-Host "    !! AFFECTED: Compromised reference in $(Split-Path -Leaf $lockfile)" -ForegroundColor Red
            $lines | ForEach-Object { Write-Host "    $($_.Line)" -ForegroundColor Red }
            $ProjectFound = 1
        } else {
            Write-Host "    OK: $(Split-Path -Leaf $lockfile) is clean" -ForegroundColor Green
        }
    } else {
        Write-Host "    SKIP: No lockfile found"
    }

    Write-Host ""
    Write-Host "  [3/4] Checking git history for plain-crypto-js..." -ForegroundColor Yellow
    $gitDir = Join-Path $ProjectDir ".git"
    if (Test-Path -LiteralPath $gitDir) {
        $gitHit = git -C $ProjectDir log -p -- pnpm-lock.yaml package-lock.json yarn.lock 2>$null | Select-String "plain-crypto-js" | Select-Object -First 3
        if ($gitHit) {
            Write-Host "    !! WARNING: plain-crypto-js appeared in lockfile history" -ForegroundColor Red
            $gitHit | ForEach-Object { Write-Host "    $($_.Line)" -ForegroundColor Red }
            $ProjectFound = 1
        } else {
            Write-Host "    OK: No trace in git history" -ForegroundColor Green
        }
    } else {
        Write-Host "    SKIP: Not a git repository"
    }

    Write-Host ""
    Write-Host "  [4/4] Checking for malicious package in node_modules..." -ForegroundColor Yellow
    $nmMal = Join-Path $ProjectDir "node_modules\plain-crypto-js"
    if (Test-Path -LiteralPath $nmMal) {
        Write-Host "    !! AFFECTED: node_modules\plain-crypto-js EXISTS" -ForegroundColor Red
        $ProjectFound = 1
    } else {
        Write-Host "    OK: plain-crypto-js not in node_modules" -ForegroundColor Green
        Write-Host "    (Note: Malware self-destructs — absence does NOT guarantee safety)" -ForegroundColor DarkGray
    }

    Write-Host ""
    if ($ProjectFound -eq 1) {
        Write-Host "  >> RESULT: !! POTENTIAL COMPROMISE" -ForegroundColor Red
        $ProjectResults += "COMPROMISED : $ProjectName"
        $GlobalFound = 1
    } else {
        Write-Host "  >> RESULT: OK CLEAN" -ForegroundColor Green
        $ProjectResults += "CLEAN       : $ProjectName"
    }
}

# ── Final summary ─────────────────────────────────────────────────────────────

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  SCAN SUMMARY" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""
foreach ($r in $ProjectResults) {
    Write-Host "  $r"
}
Write-Host ""

if ($GlobalFound -eq 1) {
    Write-Host "  !! POTENTIAL COMPROMISE DETECTED" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Immediate actions:"
    Write-Host "  1. Pin axios to 1.14.0 or 0.30.3 (pnpm add axios@1.14.0 --save-exact)"
    Write-Host "  2. For each affected project:"
    Write-Host "       Remove-Item -Recurse -Force node_modules; pnpm install --frozen-lockfile"
    Write-Host "  3. Clean global pnpm store:"
    Write-Host "       pnpm store prune"
    Write-Host "  4. Rotate ALL credentials (npm tokens, AWS, SSH, API keys)"
    Write-Host "  5. Block sfrclak.com and 142.11.206.73 at firewall"
    Write-Host "  6. If RAT artifacts found: FULL SYSTEM REBUILD"
    Write-Host ""
    Write-Host "  Ref: https://github.com/axios/axios/issues/10604"
} else {
    Write-Host "  ALL CLEAR" -ForegroundColor Green
    Write-Host ""
    Write-Host "  Preventive steps:"
    Write-Host "  - Pin axios: pnpm add axios@1.14.0 --save-exact"
    Write-Host "  - npm config set min-release-age 3   (refuse very new packages on npm install)"
    Write-Host "  - Use --frozen-lockfile in CI/CD"
    Write-Host "  - Set ignore-scripts=true in .npmrc"
}
Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
