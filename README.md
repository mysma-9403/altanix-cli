# Altanix MCP Server - Rust Static Code Review & Security Scanner

[![Altanix Security](https://altanix.dev/badge/RustSpaceLab/xtce-rs.svg)](https://altanix.dev/try)

Open-source **Model Context Protocol (MCP) server** and static security analysis CLI written in Rust.
Everything for the MCP server (`src/mcp_server.rs`) and its 6 static analyzers is built directly from Rust source in this repository under the MIT License.

## Source Architecture

- `src/mcp_server.rs` - Stdio JSON-RPC 2.0 MCP server (`initialize`, `ping`, `tools/list`, `resources/list`, `prompts/list`, `tools/call`; logs strictly on `stderr`).
- `src/taint_analysis.rs` - Cross-module taint flow analyzer (SQL injection, command injection, XSS, path traversal).
- `src/deadlock_detector.rs` - Async concurrency analyzer detecting `std::sync::Mutex` held across `.await` points and lock-order inversions.
- `src/ai_guard.rs` - AI-code risk guard catching slopsquatting typosquats across `crates.io`, `npm`, and `PyPI`, vacuous tests (`assert!(true)`), swallowed exceptions, `todo!()` stubs, and hardcoded credentials.
- `src/semver_guard.rs` - Rust public API baseline/target diff analyzer for SemVer breaking changes.
- `src/cve_sentinel.rs` & `src/vuln_client.rs` - Lockfile (`Cargo.lock`, `package-lock.json`, `requirements.txt`) CVE scanner against OSV.dev & CISA KEV with AST import reachability.
- `src/compliance.rs` - EU CRA, NIS2 Art. 21, and DORA compliance evidence evaluator.
- `src/diff_parser.rs` & `src/models.rs` - Unified git diff parser and OSV data schemas.

## MCP Tools Exposed

1. `altanix_taint_check` - Cross-module taint analysis on a unified diff or local git repository.
2. `altanix_deadlock_check` - Detects `std::sync::Mutex` across `.await` and lock-order inversions.
3. `altanix_ai_slop_guard` - Detects slopsquatting dependencies, vacuous tests, swallowed errors, and `todo!()` stubs.
4. `altanix_semver_check` - Compares Rust API signatures to flag SemVer breaking changes.
5. `altanix_cve_reachability` - Scans lockfiles against OSV.dev & CISA KEV with reachability checks.
6. `altanix_compliance_report` - Evaluates a diff against EU CRA, NIS2 Art. 21, and DORA controls.

## Build & Run from Source

### Cargo (Rust 1.85+)
```bash
cargo build --release
./target/release/altanix mcp
```

Or run unit tests:
```bash
cargo test
```

### Docker (`stdio` transport)
The included `Dockerfile` compiles the `altanix` Rust binary directly from `src/` in a multi-stage `rust:1.85-bookworm` build:
```bash
docker build -t altanix-mcp .
docker run -i --rm -v "$(pwd):/workspace" altanix-mcp
```

### Claude Code / Cursor Configuration
In Claude Code:
```bash
claude mcp add altanix -- altanix mcp
```

In Cursor (`~/.cursor/mcp.json`) or Claude Desktop:
```json
{
  "mcpServers": {
    "altanix": {
      "command": "altanix",
      "args": ["mcp"]
    }
  }
}
```

## Optional Prebuilt Installers

If you prefer a prebuilt binary instead of compiling from source:
- **Homebrew (macOS / Linux):** `brew tap mysma-9403/tap && brew install altanix`
- **Shell:** `curl -fsSL https://altanix.dev/install.sh | sh`
- **PowerShell:** `irm https://altanix.dev/install.ps1 | iex`

See [docs/MCP_SERVER.md](docs/MCP_SERVER.md) for CLI subcommands (`altanix ai-guard`, `altanix vuln-check`, `altanix compliance-report`).
