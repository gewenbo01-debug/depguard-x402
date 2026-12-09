#!/usr/bin/env node
/**
 * DepGuard x402 CLI & Local stdio MCP Server.
 * Usage:
 *   npx -y github:gewenbo01-debug/depguard-x402 --stdio
 *   npx -y github:gewenbo01-debug/depguard-x402 --scan owner/repo
 *   npx -y github:gewenbo01-debug/depguard-x402 --scan-dir . [--fail-on high]
 */

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { CANONICAL_URL } from "../src/config.js";
import { handleMcpRequest } from "../src/mcp.js";
import { runSupplyChainAudit } from "../src/scanner.js";

const args = process.argv.slice(2);

function getArg(flag) {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : null;
}

async function runStdio() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpRequest({ body: req, headers: {}, baseUrl: CANONICAL_URL });
      if (req.id !== undefined && req.id !== null) {
        process.stdout.write(JSON.stringify(res.body) + "\n");
      }
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err?.message || "Parse error" } }) + "\n"
      );
    }
  }
}

async function runScanDir(dirPath) {
  const abs = path.resolve(process.cwd(), dirPath);
  const results = [];
  for (const fname of ["package.json", "requirements.txt"]) {
    const fp = path.join(abs, fname);
    if (fs.existsSync(fp)) {
      const content = fs.readFileSync(fp, "utf8");
      const r = await runSupplyChainAudit({ manifest: content, deep: true });
      results.push({ file: fp, ...r });
    }
  }
  if (!results.length) {
    console.error(`No package.json or requirements.txt found in ${abs}`);
    process.exit(2);
  }
  console.log(JSON.stringify(results.length === 1 ? results[0] : { dir: abs, reports: results }, null, 2));
  const failOn = (getArg("--fail-on") || "").toLowerCase();
  if (failOn) {
    const hasFail = results.some((r) =>
      r.findings.some((f) => {
        const s = f.severity.toLowerCase();
        if (failOn === "critical") return s === "critical";
        if (failOn === "high") return s === "critical" || s === "high";
        return s === "critical" || s === "high" || s === "medium";
      })
    );
    if (hasFail) process.exit(1);
  }
}

async function main() {
  if (args.includes("--stdio")) return runStdio();
  const scanRepo = getArg("--scan");
  if (scanRepo) {
    const report = await runSupplyChainAudit({ repo: scanRepo, deep: false });
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  const scanDir = getArg("--scan-dir");
  if (scanDir) return runScanDir(scanDir);

  console.log(
    `DepGuard x402 CLI\n  --stdio                 Run local stdio MCP server\n  --scan <owner/repo>     Scan public GitHub repo manifests\n  --scan-dir <dir>        Scan local package.json / requirements.txt`
  );
}

main().catch((err) => {
  console.error(err?.message || err);
  process.exit(1);
});
