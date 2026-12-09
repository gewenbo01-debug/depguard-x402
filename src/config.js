/**
 * Core configuration for DepGuard x402.
 */

export const SERVICE_ID = "depguard-x402";
export const SERVICE_NAME = "DepGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://depguard.psyverse.fun";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/depguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/depguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/depguard-x402/badges/score.svg";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";

export const LICENSE_SIGNING_SECRET =
  process.env.DEPGUARD_LICENSE_SECRET || "depguard-x402-supplychain-secret-2026";

export const PRICING = {
  deepAuditAtomic: "10000", // $0.01 USDC on Base
  kitUsd: 19,
  kitAtomic: 19_000_000,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    name: "Base Mainnet",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    tokens: {
      USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 },
    },
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    name: "Arbitrum One",
    chainId: 42161,
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    tokens: {
      USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
    },
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    name: "Polygon PoS",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      USDT: { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
    },
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    name: "Ethereum Mainnet",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
    },
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    name: "Optimism",
    chainId: 10,
    rpcUrl: "https://mainnet.optimism.io",
    tokens: {
      USDC: { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      USDT: { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
    },
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const DEPGUARD_GUIDES = [
  {
    slug: "ai-slopsquatting-npm-pypi-guide",
    title: "How AI Slopsquatting Attacks Work on npm and PyPI (and How to Block Them)",
    description:
      "Prevent hallucinated package attacks where attackers register package names invented by Claude, Cursor, or Copilot on npm and PyPI.",
    keyword: "ai slopsquatting protection",
    faqQ: "What is AI slopsquatting in npm and PyPI?",
    faqA: "Slopsquatting occurs when LLMs repeatedly hallucinate a plausible-sounding package name that does not exist yet, and attackers register that name with malicious install scripts.",
    bodyParagraphs: [
      "AI coding assistants frequently invent non-existent helper libraries or misremember scoped package names. Before running npm install or pip install on AI-generated code, every dependency must be verified against live registries.",
      "DepGuard x402 queries registry.npmjs.org and pypi.org in parallel, flagging missing phantom packages, fresh <30-day registrations, and lifecycle install hooks before a single byte executes.",
    ],
  },
  {
    slug: "osv-cve-scanner-for-ai-agents",
    title: "Real-Time OSV.dev CVE Scanning for Indie SaaS & Autonomous Coding Agents",
    description:
      "Audit package.json and requirements.txt manifests against Google's OSV.dev batch vulnerability database over REST, CLI, or Remote MCP.",
    keyword: "osv cve scanner api",
    faqQ: "Why use OSV.dev instead of stale local vulnerability caches?",
    faqA: "OSV.dev aggregates real-time advisories across npm, PyPI, GitHub Advisories, and RustSec with exact affected version ranges and zero API key walls.",
    bodyParagraphs: [
      "Vibe-coded templates often lock outdated versions of express, next, fastapi, or pillow carrying known remote-code-execution or prototype-pollution CVEs.",
      "Connect https://depguard.psyverse.fun/mcp or call GET /api/deep-audit ($0.01 Base USDC) to get deterministic OSV vulnerability IDs and safe upgrade targets.",
    ],
  },
  {
    slug: "gpl-agpl-license-risk-in-vibe-coding",
    title: "Spotting AGPL, GPL & SSPL License Poisoning Before SaaS Launch or M&A",
    description:
      "Catch copyleft and non-commercial dependencies hidden in AI-generated package.json and requirements.txt files before enterprise procurement.",
    keyword: "gpl agpl license checker",
    faqQ: "Why do AGPL and GPL dependencies block SaaS acquisitions and enterprise deals?",
    faqA: "Strong copyleft licenses like AGPL-3.0 can trigger source-disclosure obligations across network-served SaaS applications, causing enterprise legal and M&A due-diligence rejections.",
    bodyParagraphs: [
      "One transitive or direct AGPL-3.0 dependency inside a vibe-coded backend can stall a $50k enterprise contract or acquisition review for weeks.",
      "DepGuard checks SPDX license strings from live npm and PyPI metadata and flags copyleft or missing licenses immediately.",
    ],
  },
  {
    slug: "npm-typosquatting-detection-ci",
    title: "Detecting npm & PyPI Typosquatting Traps in CI/CD Pull Requests",
    description:
      "Automatically flag 1-edit-distance lookalikes of popular npm and PyPI libraries like lodahs, reqeusts, or anthorpic before merge.",
    keyword: "npm typosquatting detection",
    faqQ: "How does edit-distance typosquatting detection catch malicious packages?",
    faqA: "Checking Levenshtein distance <= 1 against top high-target libraries catches single-character swaps, missing hyphens, and homoglyph lookalikes before lockfiles are committed.",
    bodyParagraphs: [
      "Single-character typos in pip install or npm install commands remain one of the easiest supply-chain compromises in production.",
      "Grab the $19 DepGuard Supply-Chain Kit to enforce automated typosquatting, slopsquatting, and OSV CVE gates on every GitHub pull request.",
    ],
  },
  {
    slug: "x402-mcp-supplychain-audit-api",
    title: "Using DepGuard x402 as an Autonomous Security Gate in Claude & Cursor",
    description:
      "Wire DepGuard into Claude Desktop, Cursor, or autonomous CI agents via stdio CLI, Streamable HTTP MCP, and x402 Base USDC.",
    keyword: "mcp supply chain security",
    faqQ: "Can DepGuard scan local projects without sending private source code?",
    faqA: "Yes. Run npx -y github:gewenbo01-debug/depguard-x402 --scan-dir . to audit package.json and requirements.txt locally, querying only public registry metadata.",
    bodyParagraphs: [
      "Autonomous agents install packages faster than humans can review lockfiles. Giving agents a read-only verification tool cuts off supply-chain compromises at generation time.",
      "Use the free /api/scan endpoint, shareable /report badges, or unlock the $19 CI hardening kit via 5-chain USDC/USDT or PayPal.",
    ],
  },
];
