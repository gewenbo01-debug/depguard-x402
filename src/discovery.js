/**
 * Machine-readable discovery documents for DepGuard x402.
 */

import { DEPGUARD_GUIDES, PAY_TO_ADDRESS, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";

export function buildX402Discovery(baseUrl) {
  return {
    version: 2,
    service: SERVICE_ID,
    name: SERVICE_NAME,
    network: "eip155:8453",
    payTo: PAY_TO_ADDRESS,
    resources: [`${baseUrl}/api/deep-audit`],
    endpoints: [
      {
        path: "/api/deep-audit",
        method: "GET",
        priceUsd: "0.01",
        amountAtomic: PRICING.deepAuditAtomic,
        description:
          "Deep npm & PyPI supply-chain audit (AI slopsquatting, OSV.dev CVEs, typosquatting, copyleft license poisoning & lifecycle hooks) ($0.01 Base USDC).",
      },
    ],
    freeEndpoints: ["/api/health", "/api/scan", "/api/kit-manifest", "/mcp"],
  };
}

export function buildOpenApiSpec(baseUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic AI slopsquatting, OSV.dev CVE, typosquatting & copyleft license scanner for npm package.json and PyPI requirements.txt.",
      "x-guidance":
        "Use FREE GET /api/scan?repo=owner/repo or POST /api/scan for instant dependency scoring. Use PAID GET /api/deep-audit?repo=owner/repo ($0.01 Base USDC via x402) for extended 40-dependency OSV & license audits.",
      contact: {
        name: "GeWenbo (gewenbo.eth)",
        url: "https://psyverse.fun/payment",
      },
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: { operationId: "healthCheck", summary: "Service health", security: [], responses: { 200: { description: "OK" } } },
      },
      "/api/scan": {
        get: {
          operationId: "scanDependencies",
          summary: "Free npm/PyPI slopsquatting, OSV CVE & copyleft license scan",
          security: [],
          parameters: [{ name: "repo", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Supply-chain audit scorecard" } },
        },
      },
      "/api/deep-audit": {
        get: {
          operationId: "deepSupplyChainAudit",
          summary: "Deep 40-package OSV CVE, slopsquatting & license audit ($0.01 Base USDC via x402)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.01", currency: "USD" },
          },
          parameters: [{ name: "repo", in: "query", required: true, schema: { type: "string" } }],
          responses: {
            200: { description: "Deep supply-chain report" },
            402: { description: "x402 Payment Required" },
          },
        },
      },
      "/api/verify-tx": {
        post: {
          operationId: "verifyKitOrder",
          summary: "Verify 5-chain USDC/USDT txHash ($19+) and issue ZIP download token",
          security: [],
          responses: { 200: { description: "Kit token issued" } },
        },
      },
    },
  };
}

export function buildMcpDiscovery(baseUrl) {
  return {
    mcpVersion: "2024-11-05",
    name: SERVICE_NAME,
    serverId: SERVICE_ID,
    version: SERVICE_VERSION,
    transport: "streamable-http",
    endpoint: `${baseUrl}/mcp`,
    openapi: `${baseUrl}/openapi.json`,
    x402: `${baseUrl}/.well-known/x402.json`,
    tools: ["scan_dependencies", "check_package_trust", "deep_supplychain_audit"],
  };
}

export function buildLlmsTxt(baseUrl) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    "> Catch hallucinated AI slopsquatting packages, OSV.dev CVEs, typosquatting lookalikes, and AGPL/GPL license traps in npm & PyPI manifests in 2 seconds.",
    "",
    "## Free Endpoints",
    `- Web Scanner UI: ${baseUrl}/`,
    `- Shareable Supply-Chain Report: ${baseUrl}/report?repo=gewenbo01-debug/depguard-x402`,
    `- Embeddable Security Badge (SVG): ${baseUrl}/badge.svg?repo=gewenbo01-debug/depguard-x402`,
    `- Live Scan API: ${baseUrl}/api/scan?repo=gewenbo01-debug/depguard-x402`,
    `- Remote MCP (Streamable HTTP): ${baseUrl}/mcp`,
    `- MCP Discovery: ${baseUrl}/.well-known/mcp.json`,
    `- OpenAPI Spec: ${baseUrl}/openapi.json`,
    "",
    "## Paid Endpoints (x402 Base USDC)",
    `- Deep Supply-Chain Audit ($0.01 USDC): ${baseUrl}/api/deep-audit?repo=gewenbo01-debug/depguard-x402`,
    "",
    "## DepGuard Supply-Chain Kit ($19 USDC/USDT on 5 chains or PayPal)",
    `- Bundle Manifest: ${baseUrl}/api/kit-manifest`,
    `- On-Chain Verify: POST ${baseUrl}/api/verify-tx`,
    `- Sovereign Payment Portal: https://psyverse.fun/payment`,
    "",
    "## Supply-Chain & Slopsquatting Guides",
    ...DEPGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`),
    "",
  ].join("\n");
}

export function buildSitemapXml(baseUrl) {
  const urls = [`${baseUrl}/`, `${baseUrl}/report`, ...DEPGUARD_GUIDES.map((g) => `${baseUrl}/guides/${g.slug}`)];
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls.map((u) => `  <url><loc>${u}</loc><changefreq>weekly</changefreq></url>`),
    "</urlset>",
  ].join("\n");
}

export function buildRobotsTxt(baseUrl) {
  return [
    "User-agent: *",
    "Allow: /",
    "User-agent: GPTBot",
    "Allow: /",
    "User-agent: ClaudeBot",
    "Allow: /",
    "User-agent: PerplexityBot",
    "Allow: /",
    `Sitemap: ${baseUrl}/sitemap.xml`,
    "",
  ].join("\n");
}
