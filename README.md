# Altanix Verified Changes Engine - Official CLI & MCP Server

[![Altanix Security](https://altanix.dev/badge/RustSpaceLab/xtce-rs.svg)](https://altanix.dev/try)

Altanix (`https://altanix.dev`) is an architectural code review CLI, static PR/MR security scanner, and local stdio MCP server written in Rust.

You can test the static engine on any public GitHub PR, GitLab MR, or raw git diff without registering at [https://altanix.dev/try](https://altanix.dev/try).

## Installation

### macOS and Linux (Homebrew)
```bash
brew tap mysma-9403/tap
brew install altanix
```

### macOS and Linux (Shell Installer)
```bash
curl -fsSL https://altanix.dev/install.sh | sh
```

### Windows (PowerShell)
```powershell
irm https://altanix.dev/install.ps1 | iex
```

## Quickstart Commands

### 1. Local Stdio MCP Server (Claude Code, Cursor, Windsurf, Antigravity)
Logs write to `stderr`, keeping `stdout` strictly clean JSON-RPC 2.0:
```bash
altanix mcp
```
In Claude Code:
```bash
claude mcp add altanix -- altanix mcp
```
In Cursor (`~/.cursor/mcp.json`):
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
Exposed MCP tools: `altanix_ai_slop_guard`, `altanix_taint_check`, `altanix_deadlock_check`, `altanix_semver_check`, `altanix_cve_reachability`, and `altanix_compliance_report`. See [docs/MCP_SERVER.md](docs/MCP_SERVER.md).

In Docker (`stdio` transport):
```bash
docker build -t altanix-mcp .
docker run -i --rm -v "$(pwd):/workspace" altanix-mcp
```

### 2. AI-Code Guard & Slopsquatting Check
Detects hallucinated or typosquatted packages across crates.io, npm, and PyPI, plus vacuous test assertions (`assert!(true)`), swallowed catches, `todo!()` stubs, and hardcoded credentials:
```bash
altanix ai-guard --check-registries
```

### 3. Local or Air-Gapped PR Review (Ollama / vLLM)
Point `LLM_BASE_URL` at any OpenAI-compatible inference server so diffs stay inside your network:
```bash
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_MODEL=qwen2.5-coder:14b
altanix scan --local --open
```

### 4. EU CRA / NIS2 / DORA Compliance Report & GitLab MR
```bash
altanix compliance-report --path . --output compliance.json --html-output compliance.html
altanix review-mr --project-id group/repo --mr 12 --base-url https://gitlab.com
```
Ready-to-use `.gitlab-ci.yml` template: `curl -fsSL https://altanix.dev/gitlab-ci.yml -o .gitlab-ci.yml`

### 5. Real-Time Dependency CVE & Full Repo Audit
```bash
altanix vuln-check --file Cargo.lock
altanix audit-repo --path . --open
```
