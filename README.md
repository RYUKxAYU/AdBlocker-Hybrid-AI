# Hybrid AdBlocker AI (Windows 11)

[![CI](https://github.com/RYUKxAYU/AdBlocker-Hybrid-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/RYUKxAYU/AdBlocker-Hybrid-AI/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/RYUKxAYU/AdBlocker-Hybrid-AI)](https://github.com/RYUKxAYU/AdBlocker-Hybrid-AI/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Quick Download:** Prebuilt Windows 11 (x64) binaries (`hybrid-adblocker-v1.0.0-win64.zip`) and SHA-256 `checksums.txt` are available on the [GitHub Releases](https://github.com/RYUKxAYU/AdBlocker-Hybrid-AI/releases) page — no Rust, Go, or Node.js installation required to run.

A three-layer Windows 11 ads, tracker, popunder, and fake download-overlay blocker combining:

1. **Rust Core Engine (`rust-engine/` -> `filter_engine.dll`)** — Thread-safe (`Arc<RwLock<...>>`) reversed domain suffix trie + Aho-Corasick matcher supporting EasyList network/exception (`@@`) rules, hosts files (`0.0.0.0` / `127.0.0.1`), and cosmetic selectors via a strict C-ABI.
2. **Go Windows Orchestrator (`go-daemon/` -> `adblocker.exe`)** — Zero-cgo (`CGO_ENABLED=0`) Windows daemon loading `filter_engine.dll` via `syscall.NewLazyDLL`, running a concurrent UDP DNS sinkhole (`127.0.0.1:53` -> `1.1.1.1:53`), Chrome/Edge Native Messaging host (`com.hybrid.adblocker`), and `netsh` DNS helpers with guaranteed `SIGINT`/`SIGTERM` DHCP restoration and `--dry-run` safety.
3. **Browser Extension (`js-extension/` -> Manifest V3)** — `document_start` guard neutralizing transparent high-`z-index` download-button overlays, blocking unauthorized `window.open` popunders and injected `target="_blank"` traps, injecting cosmetic hiding rules, and querying `adblocker.exe` via `chrome.runtime.connectNative` with graceful local fallback.

---

## Prerequisites

- **OS:** Windows 11 (x64)
- **Rust:** `rustup` with `stable-x86_64-pc-windows-msvc` (requires Visual Studio C++ Build Tools) or `stable-x86_64-pc-windows-gnu`
- **Go:** 1.22+ (`GOOS=windows`, `GOARCH=amd64`, `CGO_ENABLED=0`)
- **Node.js:** 20+ (for extension verification tests)

---

## Building from Source

### Development Build (`dist/`)
Compiles Rust + Go into `dist/`, generates `com.hybrid.adblocker.json` and `register_native_host.reg`, and runs `--dry-run --self-test`:

```powershell
.\build.ps1
```

### Production Release Package (`dist/hybrid-adblocker-v1.0.0-win64.zip`)
Compiles `filter_engine.dll` (`--release`), builds stripped `adblocker.exe` (`-ldflags="-s -w"`), stages `rules/`, `js-extension/`, `install.ps1`, `uninstall.ps1`, `README.md`, verifies `--dry-run --self-test`, generates SHA-256 `checksums.txt`, and creates the distributable `.zip`:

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
# 1. Rust Core Engine & C-ABI FFI tests
cd rust-engine
cargo test -- --nocapture
cargo build --release

# 2. Go Daemon, FFI bridge (-race), DNS sinkhole (127.0.0.1:15353), IPC & dry-run netcfg tests
cd ..\go-daemon
Copy-Item ..\rust-engine\target\release\filter_engine.dll .\filter_engine.dll -Force
go vet ./...
go test -race -v ./...
go build -o adblocker.exe .
.\adblocker.exe --dry-run --self-test

# 3. Manifest V3 JS Extension & fake download trap DOM tests
cd ..
node --test js-extension\tests\guard.test.js
```

---

## License

Licensed under the [MIT License](LICENSE).
