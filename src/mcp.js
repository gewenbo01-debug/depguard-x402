/**
 * Streamable HTTP & stdio MCP Server for DepGuard x402.
 */

import { PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import { runSupplyChainAudit } from "./scanner.js";
import { buildPaymentRequiredBody, encodeBase64Json, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "scan_dependencies",
    description:
      "Audit a public GitHub repo (owner/repo) or raw package.json / requirements.txt manifest for AI slopsquatting, OSV.dev CVEs, typosquatting, and AGPL/GPL copyleft license traps.",
    annotations: {
      title: "Free npm & PyPI Supply-Chain Scan",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        repo: { type: "string", description: "Public GitHub owner/repo or https://github.com/... URL" },
        manifest: { type: "string", description: "Raw package.json or requirements.txt contents" },
      },
    },
  },
  {
    name: "check_package_trust",
    description:
      "Verify one or more npm or PyPI packages for registry existence (slopsquatting), OSV.dev CVEs, typosquatting distance, and SPDX license risk.",
    annotations: {
      title: "Verify Single or Batch Package Trust",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        ecosystem: { type: "string", enum: ["npm", "PyPI"], description: "Package ecosystem (npm or PyPI)" },
        name: { type: "string", minLength: 1, maxLength: 120, description: "Package name to verify" },
        version: { type: "string", description: "Optional semver/pinned version" },
      },
      required: ["name"],
    },
  },
  {
    name: "deep_supplychain_audit",
    description:
      "Deep 40-dependency supply-chain audit ($0.01 Base USDC via x402): full OSV.dev batch CVE check, slopsquatting age check, lifecycle install-hook detection, and copyleft license matrix.",
    annotations: {
      title: "Deep Supply-Chain & OSV Audit (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        repo: { type: "string", description: "Public GitHub owner/repo or manifest URL" },
        manifest: { type: "string", description: "Raw package.json or requirements.txt text" },
      },
    },
  },
];

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: "2.0", id: id ?? null, error };
}

export async function handleMcpRequest({ body, headers = {}, baseUrl }, deps = {}) {
  if (!body || typeof body !== "object") {
    return { status: 400, body: jsonRpcError(null, -32600, "Invalid JSON-RPC request") };
  }

  const { id, method, params = {} } = body;

  if (method === "initialize") {
    return {
      status: 200,
      body: jsonRpcResult(id, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
      }),
    };
  }

  if (method === "notifications/initialized" || method === "ping") {
    return { status: 200, body: jsonRpcResult(id, {}) };
  }

  if (method === "tools/list") {
    return { status: 200, body: jsonRpcResult(id, { tools: TOOL_LIST }) };
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    try {
      if (toolName === "scan_dependencies") {
        const result = await runSupplyChainAudit({ repo: args.repo, manifest: args.manifest, deep: false }, deps);
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
            structuredContent: result,
          }),
        };
      }

      if (toolName === "check_package_trust") {
        const result = await runSupplyChainAudit(
          {
            packages: [
              {
                ecosystem: args.ecosystem === "PyPI" ? "PyPI" : "npm",
                name: args.name,
                version: args.version || "*",
              },
            ],
            deep: false,
          },
          deps
        );
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
            structuredContent: result,
          }),
        };
      }

      if (toolName === "deep_supplychain_audit") {
        const paymentPayload = extractPaymentHeader(headers, params?._meta);
        const resourceUrl = `${baseUrl}/api/deep-audit`;
        const description = "Deep 40-dependency npm & PyPI slopsquatting, OSV.dev CVE & license audit";
        if (!paymentPayload) {
          const reqBody = buildPaymentRequiredBody({
            amountAtomic: PRICING.deepAuditAtomic,
            resourceUrl,
            description,
          });
          return {
            status: 200,
            body: jsonRpcError(id, 402, "Payment Required ($0.01 Base USDC via x402)", reqBody),
          };
        }

        const settlement = await verifyAndSettleX402({
          paymentPayload,
          amountAtomic: PRICING.deepAuditAtomic,
          resourceUrl,
          description,
        });
        if (!settlement.ok) {
          return {
            status: 200,
            body: jsonRpcError(id, 402, `x402 settlement failed: ${settlement.reason}`, settlement),
          };
        }

        const result = await runSupplyChainAudit({ repo: args.repo, manifest: args.manifest, deep: true }, deps);
        return {
          status: 200,
          body: jsonRpcResult(id, {
            _meta: { "x402/payment-response": settlement },
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
            structuredContent: result,
          }),
          extraHeaders: {
            "PAYMENT-RESPONSE": encodeBase64Json(settlement),
          },
        };
      }

      return { status: 200, body: jsonRpcError(id, -32601, `Unknown tool: ${toolName}`) };
    } catch (err) {
      return {
        status: 200,
        body: jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: err?.message || "Audit error" }],
        }),
      };
    }
  }

  return { status: 200, body: jsonRpcError(id, -32601, `Method not found: ${method}`) };
}
