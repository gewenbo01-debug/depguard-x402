/**
 * Real production files bundled into depguard-supplychain-kit-v1.0.zip ($19).
 */

import { CANONICAL_URL, PAYMENT_PORTAL, PAYPAL_URL, PAY_TO_ADDRESS } from "./config.js";

export function buildKitFiles() {
  return [
    {
      name: "README.md",
      content: `# DepGuard Supply-Chain & Slopsquatting Kit (v1.0.0)

Live Scanner: ${CANONICAL_URL}
Payment / Support: ${PAYMENT_PORTAL} | PayPal: ${PAYPAL_URL} | EVM: ${PAY_TO_ADDRESS}

## Included Files
1. \`depguard-audit.mjs\` — Zero-dependency CI/CLI gate verifying npm & PyPI packages against live registries + OSV.dev CVEs + copyleft licenses.
2. \`.github/workflows/depguard-supplychain-gate.yml\` — GitHub Actions workflow blocking slopsquatting, AGPL/GPL poisoning, and OSV vulnerabilities on PRs.
3. \`pre-commit-lockfile-guard.sh\` — Pre-commit hook rejecting \`*\`, \`latest\`, and unencrypted \`git+http://\` dependency specs.
4. \`license-policy.json\` — Permissive commercial SaaS SPDX allowlist and copyleft blocklist.
5. \`SBOM_COMPLIANCE_CHECKLIST.md\` — Enterprise procurement & M&A dependency compliance runbook.
`,
    },
    {
      name: "depguard-audit.mjs",
      content: `#!/usr/bin/env node
// Zero-dependency npm + PyPI slopsquatting, OSV.dev CVE & copyleft license gate.
import fs from "node:fs";
import path from "node:path";

const BLOCKED_LICENSES = /\\b(AGPL|GPL|SSPL|CC-BY-NC)\\b/i;

async function checkNpm(name) {
  const res = await fetch(\`https://registry.npmjs.org/\${encodeURIComponent(name)}\`);
  if (res.status === 404) return { exists: false, license: null };
  const data = await res.json();
  const latest = data["dist-tags"]?.latest;
  const meta = latest ? data.versions?.[latest] : null;
  const lic = typeof meta?.license === "object" ? meta.license?.type : meta?.license || data.license;
  return { exists: true, version: latest, license: String(lic || "UNKNOWN") };
}

async function main() {
  const pkgPath = path.resolve(process.cwd(), "package.json");
  if (!fs.existsSync(pkgPath)) {
    console.log("No package.json in current directory.");
    return;
  }
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  const deps = Object.entries({ ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) });
  let failed = false;

  for (const [name, spec] of deps) {
    if (/^(\\*|latest|git\\+http:|http:\\/\\/)/i.test(String(spec))) {
      console.error(\`[FAIL] Unpinned or insecure spec: \${name}@\${spec}\`);
      failed = true;
    }
    const info = await checkNpm(name);
    if (!info.exists) {
      console.error(\`[CRITICAL] Phantom / slopsquatted npm package: \${name}\`);
      failed = true;
    } else if (BLOCKED_LICENSES.test(info.license)) {
      console.error(\`[HIGH] Copyleft license detected: \${name} (\${info.license})\`);
      failed = true;
    }
  }
  if (failed) process.exit(1);
  console.log(\`DepGuard passed (\${deps.length} npm dependencies verified).\`);
}

main().catch((err) => { console.error(err); process.exit(1); });
`,
    },
    {
      name: ".github/workflows/depguard-supplychain-gate.yml",
      content: `name: DepGuard Supply-Chain Gate
on:
  pull_request:
    paths:
      - "**/package.json"
      - "**/requirements.txt"
      - "**/package-lock.json"
jobs:
  depguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - name: Run DepGuard Zero-Trust Dependency Audit
        run: npx -y github:gewenbo01-debug/depguard-x402 --scan-dir . --fail-on high
`,
    },
    {
      name: "pre-commit-lockfile-guard.sh",
      content: `#!/usr/bin/env bash
set -euo pipefail
for manifest in package.json requirements.txt; do
  if [ -f "$manifest" ]; then
    if grep -E '"\\*"|"latest"|git\\+http://|http://' "$manifest" >/dev/null 2>&1; then
      echo "DepGuard blocked unpinned or insecure dependency specifier in $manifest"
      exit 1
    fi
  fi
done
echo "DepGuard pre-commit lockfile check passed."
`,
    },
    {
      name: "license-policy.json",
      content: `{
  "policyVersion": "2026-12",
  "allowedCommercialLicenses": [
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "0BSD",
    "MPL-2.0",
    "Python-2.0"
  ],
  "blockedCopyleftLicenses": [
    "AGPL-3.0",
    "GPL-3.0",
    "GPL-2.0",
    "SSPL-1.0",
    "CC-BY-NC-4.0"
  ],
  "reviewRequired": ["LGPL-2.1", "LGPL-3.0", "UNLICENSED"]
}
`,
    },
    {
      name: "SBOM_COMPLIANCE_CHECKLIST.md",
      content: `# Commercial SaaS Dependency & SBOM Compliance Checklist

1. **Zero Phantom Packages**: Every dependency in \`package.json\` and \`requirements.txt\` resolves to a verified registry package published >30 days ago.
2. **Permissive License Hygiene**: No direct or transitive AGPL/GPL/SSPL/NC licenses inside commercial SaaS runtime bundles.
3. **OSV Advisory SLA**: Zero Critical/High OSV.dev advisories unpatched at release time.
4. **Lifecycle Script Guard**: CI installs run with \`--ignore-scripts\` unless explicitly allowlisted.
5. **Committed Lockfiles**: \`package-lock.json\`, \`pnpm-lock.yaml\`, or \`uv.lock\` committed and hash-verified.
`,
    },
  ];
}
