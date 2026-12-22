# Hybrid AdBlocker AI (Windows 11)

[![CI](https://github.com/RYUKxAYU/AdBlocker-Hybrid-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/RYUKxAYU/AdBlocker-Hybrid-AI/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/RYUKxAYU/AdBlocker-Hybrid-AI)](https://github.com/RYUKxAYU/AdBlocker-Hybrid-AI/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Quick Download:** Prebuilt Windows 11 (x64) binaries (`hybrid-adblocker-v1.0.0-win64.zip`) and SHA-256 `checksums.txt` are available on the [GitHub Releases](https://github.com/RYUKxAYU/AdBlocker-Hybrid-AI/releases) page — no Rust, Go, or Node.js installation required to run.

A three-layer Windows 11 ad, tracker, YouTube, popunder, and fake download-overlay blocker combining:

1. **Rust Core Engine (`rust-engine/` -> `filter_engine.dll`)** — Thread-safe (`Arc<RwLock<...>>`) reversed domain suffix trie + Aho-Corasick matcher supporting EasyList network/exception (`@@`), cosmetic/cosmetic-exception (`#@#`), and hosts rules via a strict C-ABI:
   - Lock-free off-thread hot-reloads (`reload_rules`) and Chrome Manifest V3 `declarativeNetRequest` JSON compilation (`export_dnr_ruleset`).
   - Built-in protected-domain guard ensuring `googlevideo.com`, `youtube.com`, `ytimg.com`, and `googleapis.com` (and their subdomains) can never be wildcard-blocked or auto-learned.
   - Automatic exclusion of YouTube ad player containers (`.ytp-ad-player-overlay`, `.ytp-ad-module`) from cosmetic hiding rules to prevent audio-only unskippable ad fallbacks.
2. **Go Windows Orchestrator (`go-daemon/` -> `adblocker.exe`)** — Zero-cgo (`CGO_ENABLED=0`) Windows daemon loading `filter_engine.dll` via `syscall.NewLazyDLL`:
   - Concurrent UDP DNS sinkhole (`127.0.0.1:53` -> `1.1.1.1:53`) returning instant `NXDOMAIN` (`Rcode = 3`) with a `60s` negative-caching SOA TTL (eliminating `0.0.0.0` TCP/TLS timeout stalls).
   - Chrome/Edge Native Messaging host (`com.hybrid.adblocker`) with a non-blocking buffered `LEARN_DOMAIN` worker (`chan string`, capacity 256) that validates and deduplicates newly discovered ad/telemetry domains into `rules/learned_rules.txt`, hot-reloads `filter_engine.dll`, exports updated MV3 DNR rules, and pushes async `DNR_UPDATED` notifications back to the extension.
   - Windows `netsh` DNS helpers with guaranteed `SIGINT`/`SIGTERM` DHCP restoration and `--dry-run` safety.
3. **Browser Extension (`js-extension/` -> Manifest V3)** — Dual-path browser protection with zero extra latency on general sites:
   - **General Sites (`guard_core.js` + `content_guard.js`):** `document_start` guard neutralizing transparent high-`z-index` download-button overlays, blocking unauthorized `window.open` popunders and injected `target="_blank"` traps, and injecting cosmetic hiding rules.
   - **Adaptive YouTube Guard (`adaptive_yt.js` in `MAIN` world + `yt_bridge.js` in `ISOLATED` world, scoped strictly to `*://*.youtube.com/*`):** Fast-path `JSON.parse` / `window.fetch` sanitizer stripping nested ad keys (`adPlacements`, `playerAds`, `adSlots`, `adBreakParams`, `instreamAdBreak`, `linearAdSequenceRenderer`, and `*ad*slot*`) while bypassing non-ad JSON in `< 1ms`; `150ms` audio-only/SSAI ad recovery loop (restores hidden `<video>`, mutes & fast-forwards ads at `16x`, clicks obfuscated skip buttons in `.ytp-ad-module`, and cleanly restores `muted = false` / `playbackRate = 1.0`); and `PerformanceObserver` beacon discovery forwarding newly seen ad domains for native MV3 `declarativeNetRequest.updateDynamicRules()` blocking.

---

## Prerequisites

- **OS:** Windows 11 (x64)
- **Rust:** `rustup` with `stable-x86_64-pc-windows-msvc` (requires Visual Studio C++ Build Tools) or `stable-x86_64-pc-windows-gnu`
- **Go:** 1.22+ (`GOOS=windows`, `GOARCH=amd64`, `CGO_ENABLED=0`)
- **Node.js:** 20+ (for extension verification tests)

---

## Building from Source

### Development Build (`dist/`)
Compiles Rust + Go into `dist/`, initializes `rules/learned_rules.txt` if missing, stages `rules/` and `js-extension/` (including `adaptive_yt.js` and `yt_bridge.js`), generates `com.hybrid.adblocker.json` and `register_native_host.reg`, and runs `--dry-run --self-test`:

```powershell
.\build.ps1
```

### Production Release Package (`dist/hybrid-adblocker-v1.0.0-win64.zip`)
Compiles `filter_engine.dll` (`--release`), builds stripped `adblocker.exe` (`-ldflags="-s -w"`), stages `rules/` (`blocklist.txt`, `whitelist.txt`, `learned_rules.txt`), `js-extension/`, `install.ps1`, `uninstall.ps1`, `README.md`, verifies `--dry-run --self-test`, generates SHA-256 `checksums.txt`, and creates the distributable `.zip`:

```powershell
.\scripts\package_release.ps1
```

---

## Step-by-Step Installation (Chrome & Edge)

1. **Extract the release bundle** (`hybrid-adblocker-v1.0.0-win64.zip`) to a permanent folder (e.g., `C:\Tools\hybrid-adblocker\`).
2. **Load the unpacked extension**:
   - **Google Chrome:** Navigate to `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `js-extension` folder.
   - **Microsoft Edge:** Navigate to `edge://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `js-extension` folder.
3. **Copy the 32-character Extension ID** shown on the extension card.
4. **Register the Native Messaging Host**:
   Run `install.ps1` from the extracted bundle directory and paste your Extension ID when prompted:
   ```powershell
   .\install.ps1
   ```
   This writes `com.hybrid.adblocker.json`, exports `register_native_host.reg`, registers both Chrome and Edge `HKCU\Software\...\NativeMessagingHosts\com.hybrid.adblocker` keys, and optionally creates a Windows Scheduled Task (`HybridAdBlockerDaemon`) to launch `adblocker.exe` at logon.
5. **Reload the extension** in `chrome://extensions` or `edge://extensions`. Click the Hybrid AdBlocker toolbar icon to confirm **Daemon Connected**.

---

## Running `adblocker.exe`

### Safe Verification Mode (No System DNS Changes)
```powershell
.\adblocker.exe --dry-run --self-test --rules .\rules
```

### Live System DNS Sinkhole Mode (Elevated PowerShell)
```powershell
.\adblocker.exe --rules .\rules --adapter "Wi-Fi"
```
Press `Ctrl+C` (`SIGINT`/`SIGTERM`) to automatically restore DHCP DNS (`netsh interface ip set dns name="Wi-Fi" dhcp`) before exiting.

---

## Uninstalling

To restore automatic DHCP DNS across active network adapters, remove the Chrome/Edge Native Messaging registry keys, and delete the logon Scheduled Task:

```powershell
.\uninstall.ps1
```
*(Pass `-DryRun` to preview actions without modifying the system.)*

---

## Running the Automated Verification Suite

```powershell
# 1. Rust Core Engine, protected domains, hot-reload, & MV3 DNR export tests
cd rust-engine
cargo test -- --nocapture
cargo build --release

# 2. Go Daemon, FFI bridge (-race), instant NXDOMAIN DNS sinkhole (127.0.0.1:15353), async LEARN_DOMAIN IPC & dry-run netcfg tests
cd ..\go-daemon
Copy-Item ..\rust-engine\target\release\filter_engine.dll .\filter_engine.dll -Force
go vet ./...
go test -race -v ./...
$env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
go build -o adblocker.exe .
.\adblocker.exe --dry-run --self-test --rules ..\rules

# 3. Manifest V3 JS Extension, fake download trap DOM guard, & adaptive YouTube / DNR tests
cd ..
node --test js-extension\tests\guard.test.js js-extension\tests\adaptive_yt.test.js
```

---

## License

Licensed under the [MIT License](LICENSE).
