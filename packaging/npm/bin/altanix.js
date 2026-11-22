#!/usr/bin/env node
/**
 * @altanix/cli — Multi-Platform Native Binary Wrapper
 * Automatically resolves or downloads the native Altanix Rust binary for macOS, Linux, or Windows
 * and forwards all CLI arguments (`npx @altanix/cli audit-repo --path .`).
 */
const { spawnSync, execSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const os = require("os");

function resolveInstalledBinary() {
  const isWin = process.platform === "win32";
  const binName = isWin ? "altanix.exe" : "altanix";

  const candidatePaths = [
    path.join(os.homedir(), ".altanix", "bin", binName),
    path.join(os.homedir(), ".cargo", "bin", binName),
    path.join(os.homedir(), ".local", "bin", binName),
    "/usr/local/bin/altanix",
    "/opt/homebrew/bin/altanix",
    "/usr/bin/altanix",
  ];

  for (const candidate of candidatePaths) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

function bootstrapNativeBinary() {
  const isWin = process.platform === "win32";
  if (isWin) {
    execSync(
      'powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://altanix.dev/install.ps1 | iex"',
      { stdio: "inherit" }
    );
  } else {
    execSync("curl -fsSL https://altanix.dev/install.sh | sh", {
      stdio: "inherit",
    });
  }
  return resolveInstalledBinary() || (isWin ? "altanix.exe" : "altanix");
}

function main() {
  let binary = resolveInstalledBinary();
  if (!binary) {
    binary = bootstrapNativeBinary();
  }

  const result = spawnSync(binary, process.argv.slice(2), {
    stdio: "inherit",
    env: process.env,
  });

  if (result.error) {
    console.error(`[altanix] Failed to launch binary '${binary}':`, result.error.message);
    process.exit(1);
  }
  process.exit(result.status ?? 0);
}

main();
