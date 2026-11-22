# 🪶 Altanix Verified Changes Engine — Official CLI Distribution

**Altanix** ([https://altanix.dev](https://altanix.dev)) is an Architectural Code Review, Full-Repository Security Auditor, and Proof-Carrying PR Engine built in Rust.

## 🚀 1-Command Installation

### macOS & Linux (Homebrew)
```bash
brew tap mysma-9403/tap
brew install altanix
```

### macOS & Linux (Direct Shell Installer)
```bash
curl -fsSL https://altanix.dev/install.sh | sh
```

### Debian / Ubuntu (APT / `.deb`)
```bash
curl -fsSL https://altanix.dev/releases/altanix_0.1.0_amd64.deb -o altanix.deb
sudo dpkg -i altanix.deb
```
Or add the official Altanix APT repository:
```bash
echo "deb [trusted=yes] https://altanix.dev/apt ./" | sudo tee /etc/apt/sources.list.d/altanix.list
sudo apt update && sudo apt install altanix
```

### Windows 10 / 11 (PowerShell)
```powershell
irm https://altanix.dev/install.ps1 | iex
```

---

## ⚡ Quickstart Commands

### 1. Run a 4-Stage Full-Repository Audit (with interactive HTML report)
```bash
altanix audit-repo --path . --open
```

### 2. Audit Local Uncommitted Changes Before Push
```bash
altanix scan --local --open
```

### 3. Real-Time Dependency CVE & Reachability Check
```bash
altanix vuln-check --file Cargo.lock
```
