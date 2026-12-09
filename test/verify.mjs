import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { routeRequest } from "../src/router.js";
import { findTyposquatMatch, parseManifestText, runSupplyChainAudit } from "../src/scanner.js";
import { buildZipBuffer, getKitManifest, issueKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function mockFetch(url, options = {}) {
  const u = String(url);
  if (u.startsWith("https://registry.npmjs.org/express")) {
    return Promise.resolve({
      ok: true,
      status: 200,
      json: async () => ({
        "dist-tags": { latest: "4.21.2" },
        time: { created: "2010-12-29T00:00:00.000Z" },
        versions: { "4.21.2": { license: "MIT" } },
      }),
    });
  }
  if (u.startsWith("https://registry.npmjs.org/lodahs")) {
    return Promise.resolve({ ok: false, status: 404, json: async () => ({}) });
  }
  if (u.startsWith("https://registry.npmjs.org/agpl-lib")) {
    return Promise.resolve({
      ok: true,
      status: 200,
      json: async () => ({
        "dist-tags": { latest: "1.0.0" },
        time: { created: "2020-01-01T00:00:00.000Z" },
        versions: { "1.0.0": { license: "AGPL-3.0", scripts: { postinstall: "node evil.js" } } },
      }),
    });
  }
  if (u === "https://api.osv.dev/v1/querybatch") {
    const body = JSON.parse(options.body || "{}");
    return Promise.resolve({
      ok: true,
      status: 200,
      json: async () => ({
        results: (body.queries || []).map((q) =>
          q.package.name === "express" ? { vulns: [{ id: "GHSA-test-0001" }] } : { vulns: [] }
        ),
      }),
    });
  }
  return Promise.resolve({ ok: false, status: 404, text: async () => "", json: async () => ({}) });
}

function makeRes() {
  let status = 200;
  let headers = {};
  const chunks = [];
  return {
    writeHead(s, h) { status = s; headers = h; },
    end(b) { if (b) chunks.push(Buffer.isBuffer(b) ? b : Buffer.from(String(b))); },
    getStatus: () => status,
    getHeaders: () => headers,
    getText: () => Buffer.concat(chunks).toString("utf8"),
    getBuf: () => Buffer.concat(chunks),
  };
}

// 1. Typosquatting & manifest parsing
assert.equal(findTyposquatMatch("lodahs", "npm"), "lodash");
assert.equal(findTyposquatMatch("reqeusts", "PyPI"), "requests");
const parsedPy = parseManifestText("fastapi==0.115.0\n# comment\nreqeusts>=2.0");
assert.equal(parsedPy.items.length, 2);

// 2. Scanner detects slopsquatting, typosquatting, OSV CVE, AGPL & postinstall
const manifest = JSON.stringify({
  dependencies: {
    express: "4.21.2",
    lodahs: "^1.0.0",
    "agpl-lib": "*",
  },
});
const audit = await runSupplyChainAudit({ manifest, deep: true }, { fetchImpl: mockFetch });
assert.equal(audit.counts.phantomOrSlopsquatted, 1);
assert.equal(audit.counts.vulnerablePackages, 1);
assert.equal(audit.counts.copyleftPackages, 1);
assert.ok(audit.findings.some((f) => f.id === "SLOPSQUAT_NOT_FOUND"));
assert.ok(audit.findings.some((f) => f.id === "TYPOSQUAT_LOOKALIKE"));
assert.ok(audit.findings.some((f) => f.id === "OSV_KNOWN_CVE"));
assert.ok(audit.findings.some((f) => f.id === "COPYLEFT_LICENSE"));
assert.ok(audit.findings.some((f) => f.id === "UNPINNED_OR_INSECURE_SPEC"));

// 3. ZIP & HMAC kit token
const manifestInfo = getKitManifest();
assert.equal(manifestInfo.totalFiles, 6);
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.subarray(0, 2).toString("utf8"), "PK");
const tok = issueKitToken({ payer: "0xabc", chain: "base", txHash: "0x" + "1".repeat(64), amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);

// 4. Router checks: 402-first + CORS expose headers + HEAD / + MCP tools/list
const r402 = makeRes();
await routeRequest({ method: "GET", url: "/api/deep-audit", headers: { host: "depguard.psyverse.fun" } }, r402, { fetchImpl: mockFetch });
assert.equal(r402.getStatus(), 402);
assert.ok(r402.getHeaders()["PAYMENT-REQUIRED"]);
assert.ok(r402.getHeaders()["Access-Control-Expose-Headers"].includes("PAYMENT-RESPONSE"));

const rHead = makeRes();
await routeRequest({ method: "HEAD", url: "/sitemap.xml", headers: { host: "depguard.psyverse.fun" } }, rHead, { fetchImpl: mockFetch });
assert.equal(rHead.getStatus(), 200);
assert.equal(rHead.getText(), "");

const rMcp = makeRes();
await routeRequest(
  { method: "POST", url: "/mcp", headers: { host: "depguard.psyverse.fun" }, body: { jsonrpc: "2.0", id: 1, method: "tools/list" } },
  rMcp,
  { fetchImpl: mockFetch }
);
assert.equal(rMcp.getStatus(), 200);
const mcpJson = JSON.parse(rMcp.getText());
assert.equal(mcpJson.result.tools.length, 3);
assert.equal(mcpJson.result.tools[0].annotations.readOnlyHint, true);

// 5. stdio MCP CLI test
const cliPath = path.resolve(__dirname, "../bin/cli.mjs");
const stdioOut = await new Promise((resolve, reject) => {
  const cp = spawn(process.execPath, [cliPath, "--stdio"], { stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  cp.stdout.on("data", (d) => { out += d.toString("utf8"); });
  cp.on("close", (code) => (code === 0 ? resolve(out) : reject(new Error(`CLI exited ${code}`))));
  cp.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n");
  cp.stdin.end();
});
assert.ok(stdioOut.includes("scan_dependencies"));

console.log("ALL DEPGUARD-X402 TESTS PASSED");
