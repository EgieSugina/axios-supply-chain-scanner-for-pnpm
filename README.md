# Axios supply-chain detection (pnpm)

Shell scripts scan **immediate subfolders** of a chosen root for signs of the **axios@1.14.1** / **axios@0.30.4** npm incident (malicious **plain-crypto-js** and related IOCs). Only directories that contain a `package.json` are treated as projects—nested workspaces under those folders are not opened as separate projects.

| Platform | Script |
|----------|--------|
| macOS / Linux | `check-pnpm.sh` |
| Windows | `check-pnpm.ps1` |

## What it checks

**Global (once per run)**

- **pnpm store** — folders named `plain-crypto-js` under the store (depth limited).
- **RAT / persistence IOCs** — platform-specific paths and registry (Windows adds checks for `%ProgramData%\wt.exe`, temp payloads, and a suspicious `MicrosoftUpdate` Run key; macOS/Linux cover their respective artifact paths).
- **C2** — active connections to **142.11.206.73** via `netstat` (and `ss` on Linux where available). On **macOS/Linux**, a shallow grep of `/var/log` for **sfrclak.com** is also run; **Windows** skips automated DNS log scanning (scripts suggest checking Defender/DNS logs manually).

**Per project** (each qualifying subfolder)

1. **Installed axios** — `pnpm list axios` (depth 0, then shallow tree if needed) for compromised versions.
2. **Lockfile** — `pnpm-lock.yaml`, else `package-lock.json`, else `yarn.lock`, for **1.14.1** / **0.30.4**; the PowerShell script also flags **plain-crypto-js** in lockfile text.
3. **Git history** — `git log -p` on those lockfiles for **plain-crypto-js** (requires a `.git` directory in the project folder).
4. **`node_modules`** — presence of **`plain-crypto-js`** (malware may self-remove; absence is not a guarantee of safety).

If anything matches, the scripts print remediation hints (pin axios, reinstall, `pnpm store prune`, credential rotation, blocking IOCs). **Node.js** and **pnpm** are required for dependency checks; **git** is required for history checks.

## Run locally

**Unix (bash):**

```bash
chmod +x check-pnpm.sh
./check-pnpm.sh              # current directory as scan root
./check-pnpm.sh /path/to/root
```

**Windows (PowerShell):**

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\check-pnpm.ps1
.\check-pnpm.ps1 -RootDir D:\path\to\root
```

## Run via `curl` / download from GitHub

Base URL (this repo, branch `main`): `https://raw.githubusercontent.com/EgieSugina/axios-supply-chain-scanner-for-pnpm/main/`. If you use a fork or another default branch, swap the owner, repo, and path segment after `raw.githubusercontent.com/`.

### macOS / Linux — pipe to `bash`

Review the script on GitHub before executing remote code.

```bash
curl -fsSL "https://raw.githubusercontent.com/EgieSugina/axios-supply-chain-scanner-for-pnpm/main/check-pnpm.sh" | bash
```

Optional scan root (first argument to the script):

```bash
curl -fsSL "https://raw.githubusercontent.com/EgieSugina/axios-supply-chain-scanner-for-pnpm/main/check-pnpm.sh" | bash -s -- /path/to/scan/root
```

`-f` fails on HTTP errors; `-s` is silent; `-S` shows errors; `-L` follows redirects.

### Windows — download then run (recommended)

Avoid piping straight into `Invoke-Expression` unless you fully trust the source. Save the file, read it, then run:

```powershell
$url = "https://raw.githubusercontent.com/EgieSugina/axios-supply-chain-scanner-for-pnpm/main/check-pnpm.ps1"
$out = Join-Path $env:TEMP "check-pnpm.ps1"
curl.exe -fsSL $url -o $out
powershell -NoProfile -ExecutionPolicy Bypass -File $out
```

With a custom root directory:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File $out -RootDir "D:\path\to\scan\root"
```

Equivalent download without `curl.exe`:

```powershell
Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing
```

## Credits

Indicators and remediation align with community write-ups and tooling. **[theNetworkChuck/axios-attack-guide](https://github.com/theNetworkChuck/axios-attack-guide)** collects detection scripts (`check.sh` / `check.ps1`), IOCs, and a protection guide for the Axios npm supply chain incident. Script headers also cite StepSecurity, Socket.dev, and [axios/axios#10604](https://github.com/axios/axios/issues/10604).

## References

- [axios/axios#10604](https://github.com/axios/axios/issues/10604)
