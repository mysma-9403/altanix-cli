# Altanix Ecosystem Guide: MCP Server, AI Slop Guard, Ollama & GitLab CI

## 1. Local MCP Server (`altanix mcp`) for Claude Code, Cursor & Windsurf

Run Altanix's Rust static analyzers (`taint_check`, `deadlock_check`, `ai_slop_guard`, `semver_check`, `cve_reachability`, `compliance_report`) in `<100ms` directly from your coding agent over stdio JSON-RPC 2.0.

Add to `~/.claude/claude_desktop_config.json` or `.mcp.json`:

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

Or run via Docker over `stdio`:

```bash
docker build -t altanix-mcp .
docker run -i --rm -v "$(pwd):/workspace" altanix-mcp
```

## 2. AI-Code & Slopsquatting Guard (`altanix ai-guard`)

Catches LLM-hallucinated dependencies (typosquats and HTTP 404 phantom crates/npm/PyPI packages), vacuous assertions (`assert!(true)`, `expect(true).toBe(true)`), swallowed exceptions, and `todo!()` stubs:

```bash
altanix ai-guard --local --check-registries
```

## 3. 100% Local / Air-Gapped LLM (Ollama, vLLM, LiteLLM)

Keep 100% of source code inside your private machine or EU VPC:

```bash
export LLM_BASE_URL="http://localhost:11434/v1"
export LLM_MODEL="qwen2.5-coder:14b"
altanix scan --local --language en --open
```

## 4. EU CRA / NIS2 / DORA Compliance Report

Generate audit-ready regulatory evidence (JSON + printable HTML/PDF):

```bash
altanix compliance-report --base origin/main --html-output eu_compliance.html
```

## 5. GitLab Merge Requests & CI (Cloud & Self-Hosted)

Download our ready-to-use pipeline template directly from:
- `curl -O https://altanix.dev/gitlab-ci.yml`
- Or point a GitLab Merge Request webhook to `https://altanix.dev/api/webhooks/gitlab` with `X-Gitlab-Token`.
- Direct CLI usage:
  `altanix review-mr --project-id group/repo --mr 42 --base-url https://gitlab.yourcompany.com --gitlab-token $GITLAB_TOKEN --publish`
