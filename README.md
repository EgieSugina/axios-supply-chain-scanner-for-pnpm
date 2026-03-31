# Axios supply-chain detection (pnpm)

Scripts scan sibling folders under a root directory for signs of the **axios@1.14.1** / **axios@0.30.4** incident (malicious **plain-crypto-js**). They also run a few global checks (pnpm store, RAT IOCs, C2 connections).

| Platform | Script |
|----------|--------|
| macOS / Linux | `check-pnpm.sh` |
| Windows | `check-pnpm.ps1` |

## Run locally

**Unix (bash):**

```bash
chmod +x check-pnpm.sh
./check-pnpm.sh              # current directory
./check-pnpm.sh /path/to/root
```

**Windows (PowerShell):**

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\check-pnpm.ps1
.\check-pnpm.ps1 -RootDir D:\path\to\root
```

Requires **Node.js**, **pnpm**, and (for git history checks) **git** on your `PATH`.

## Run via `curl` from GitHub raw URLs

Replace `OWNER`, `REPO`, and `BRANCH` (for example `main` or `master`) with your fork or upstream.

### macOS / Linux — pipe to `bash`

Download and execute in one step (always review the script on GitHub before running remote code):

```bash
curl -fsSL "https://raw.githubusercontent.com/OWNER/REPO/BRANCH/check-pnpm.sh" | bash
```

Optional scan root (first argument to the script):

```bash
curl -fsSL "https://raw.githubusercontent.com/OWNER/REPO/BRANCH/check-pnpm.sh" | bash -s -- /path/to/scan/root
```

Flags: `-f` fails on HTTP errors, `-s` silent, `-S` shows errors, `-L` follows redirects.

### Windows — download then run (recommended)

Avoid piping straight into `Invoke-Expression` unless you fully trust the source. Prefer saving the file, reading it, then executing:

```powershell
$url = "https://raw.githubusercontent.com/OWNER/REPO/BRANCH/check-pnpm.ps1"
$out = Join-Path $env:TEMP "check-pnpm.ps1"
curl.exe -fsSL $url -o $out
powershell -NoProfile -ExecutionPolicy Bypass -File $out
```

With a custom root directory:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File $out -RootDir "D:\path\to\scan\root"
```

Equivalent download with PowerShell (no `curl.exe`):

```powershell
Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing
```

## Credits

Indicators, remediation steps, and public write-ups in this space owe a lot to community resources. **[theNetworkChuck/axios-attack-guide](https://github.com/theNetworkChuck/axios-attack-guide)** bundles detection scripts (`check.sh` / `check.ps1`), IOCs, and a protection guide for the Axios npm supply chain incident.

## References

- [axios/axios#10604](https://github.com/axios/axios/issues/10604)
