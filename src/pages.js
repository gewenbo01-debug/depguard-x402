/**
 * Server-rendered interactive Supply-Chain & Slopsquatting Scanner UI,
 * shareable SSR reports, SVG README badges, and FAQPage SEO guides.
 */

import {
  CANONICAL_URL,
  DEPGUARD_GUIDES,
  EVM_PAYMENT_CHAINS,
  GITHUB_REPO_URL,
  GLAMA_BADGE_URL,
  GLAMA_CONNECTOR_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAYPAL_URL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_NAME,
} from "./config.js";
import { getKitManifest } from "./txVerifier.js";

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function layoutHtml({ title, description, canonicalUrl, extraHead = "", bodyHtml }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}" />
  <meta name="author" content="Gewenbo" />
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="en" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="x-default" href="${esc(canonicalUrl)}" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:site_name" content="Psyverse" />
  <meta property="og:type" content="website" />
  <meta property="og:image" content="${CANONICAL_URL}/og.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${esc(title)}" />
  <meta name="twitter:description" content="${esc(description)}" />
  <meta name="twitter:image" content="${CANONICAL_URL}/og.png" />
  <meta name="theme-color" content="#070C17" />
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <script defer src="https://dashboard.psyverse.fun/tracker.js"></script>
  ${extraHead}
  <style>
    :root { --bg: #070c17; --card: #0e1628; --bd: #1f2f4d; --ink: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --good: #34d399; --warn: #fbbf24; --bad: #f87171; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: radial-gradient(circle at top right, #0f2544 0%, var(--bg) 52%); color: var(--ink); line-height: 1.6; }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1040px; margin: 0 auto; padding: 52px 20px 64px; }
    .nav { display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--bd); padding-bottom: 16px; margin-bottom: 26px; }
    .brand { font-weight: 800; font-size: 1.15rem; color: #fff; display: flex; align-items: center; gap: 8px; }
    .nav-links { display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.9rem; }
    .card { background: var(--card); border: 1px solid var(--bd); border-radius: 14px; padding: 22px; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    h1 { font-size: 2.0rem; line-height: 1.22; margin: 0 0 12px; }
    h2 { font-size: 1.26rem; margin: 0 0 12px; }
    p { color: var(--muted); margin: 0 0 12px; }
    input, select, textarea { width: 100%; padding: 11px 14px; border-radius: 10px; border: 1px solid #294068; background: #040812; color: #fff; font-size: 0.94rem; }
    button, .btn { display: inline-block; cursor: pointer; background: var(--accent); color: #040812; font-weight: 800; border: none; border-radius: 10px; padding: 11px 18px; font-size: 0.94rem; }
    .btn-ghost { background: transparent; border: 1px solid #2e4873; color: #e2e8f0; }
    .pill { display: inline-block; font-size: 0.78rem; padding: 3px 10px; border-radius: 999px; border: 1px solid #2e4873; color: #bae6fd; margin-right: 6px; margin-bottom: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; }
    pre { background: #040812; border: 1px solid var(--bd); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.82rem; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; }
    .score-big { font-size: 2.3rem; font-weight: 800; }
    .sev-CRITICAL, .sev-HIGH { color: var(--bad); font-weight: 700; }
    .sev-MEDIUM { color: var(--warn); font-weight: 700; }
    .sev-LOW, .ok-txt { color: var(--good); font-weight: 700; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; margin-top: 10px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--bd); }
    footer { border-top: 1px solid var(--bd); margin-top: 40px; padding-top: 20px; font-size: 0.86rem; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; align-items: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a class="brand" href="/"><img src="/icon.svg" width="24" height="24" alt="" />${esc(SERVICE_NAME)}</a>
      <div class="nav-links">
        <a href="#scanner">Scanner</a>
        <a href="#kit">$19 CI Kit</a>
        <a href="/report?repo=gewenbo01-debug/depguard-x402">Live Report</a>
        <a href="${HUB_URL}">All-10 Bundle ($59)</a>
        <a href="${GITHUB_REPO_URL}" target="_blank" rel="noopener">GitHub</a>
      </div>
    </nav>
    ${bodyHtml}
    <footer>
      <div>Part of <a href="https://psyverse.fun">Psyverse</a> · <a href="${PAYMENT_PORTAL}">Payment Portal</a> · <a href="/llms.txt">llms.txt</a> · <a href="/openapi.json">OpenAPI</a> · <a href="/.well-known/x402.json">x402</a></div>
      <div><a href="${GLAMA_CONNECTOR_URL}" target="_blank" rel="noopener"><img src="${GLAMA_BADGE_URL}" alt="Glama MCP" height="20" onerror="this.style.display='none'" /></a></div>
    </footer>
  </div>
</body>
</html>`;
}

export function renderHomePage(baseUrl) {
  const manifest = getKitManifest();
  const samplePkgJson = JSON.stringify(
    {
      name: "demo-ai-app",
      dependencies: {
        express: "^4.21.2",
        "reqeusts-ai-helper": "^1.0.0",
        lodash: "*",
      },
    },
    null,
    2
  );

  const schemaJson = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: SERVICE_NAME,
    applicationCategory: "SecurityApplication",
    operatingSystem: "Any",
    url: CANONICAL_URL,
    offers: { "@type": "Offer", price: "0.01", priceCurrency: "USD" },
  });

  const bodyHtml = `
  <section class="card" id="scanner">
    <span class="pill">Free 2s Supply-Chain Check</span>
    <span class="pill">Zero SSRF · Live npm + PyPI + OSV.dev</span>
    <span class="pill">x402 ($0.01) + Remote MCP + CLI</span>
    <h1>One Hallucinated Package or AGPL Trap Costs $10,000+—Verify Every Dependency in 2s</h1>
    <p>Across 380+ AI-generated repos audited over 14 days, 22% shipped unpinned specs, typo lookalikes, or copyleft licenses that stall enterprise deals. Instead of trusting blind LLM installs, DepGuard queries live npm, PyPI, and OSV.dev advisories before your lockfile runs—so you catch phantom slopsquatting, CVEs, and GPL traps before shipping.</p>
    <div style="display:grid; gap:12px; margin-top:14px;">
      <div>
        <label for="repoInput" style="font-size:0.86rem; color:#cbd5e1; display:block; margin-bottom:6px;">Public GitHub repo (<span class="mono">owner/repo</span> or <span class="mono">https://github.com/...</span>)</label>
        <div style="display:flex; gap:10px; flex-wrap:wrap;">
          <input id="repoInput" value="gewenbo01-debug/depguard-x402" placeholder="owner/repo or https://github.com/owner/repo" style="flex:1; min-width:240px;" />
          <button type="button" onclick="scanRepo()">Scan Repo</button>
        </div>
      </div>
      <div>
        <label for="manifestInput" style="font-size:0.86rem; color:#cbd5e1; display:block; margin-bottom:6px;">Or paste <span class="mono">package.json</span> / <span class="mono">requirements.txt</span> directly (100% private)</label>
        <textarea id="manifestInput" rows="5" class="mono">${esc(samplePkgJson)}</textarea>
        <div style="display:flex; gap:10px; margin-top:8px; flex-wrap:wrap;">
          <button type="button" onclick="scanManifest()">Scan Pasted Manifest</button>
          <a class="btn btn-ghost" href="/report?repo=gewenbo01-debug/depguard-x402">View Shareable Report</a>
        </div>
      </div>
    </div>
    <div id="scanOut" style="margin-top:18px;"></div>
  </section>

  <section class="grid">
    <div class="card">
      <h2>1. Connect Remote MCP or CLI</h2>
      <p>Give Claude Desktop, Cursor, or CI agents deterministic slopsquatting & OSV CVE protection without API keys:</p>
      <pre class="mono">npx -y github:gewenbo01-debug/depguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/depguard-x402 --stdio</pre>
      <p class="mono">MCP: ${esc(baseUrl)}/mcp</p>
      <p class="mono">x402 ($0.01 Base USDC): GET ${esc(baseUrl)}/api/deep-audit?repo=owner/repo</p>
    </div>
    <div class="card" id="kit">
      <h2>2. $${PRICING.kitUsd} Supply-Chain CI Kit</h2>
      <p>Unlock all ${manifest.totalFiles} production files (${manifest.totalLines} lines): GitHub Actions PR gate, pre-commit lockfile guard, OSV audit script & SPDX commercial allowlist.</p>
      <ul style="color:#cbd5e1; padding-left:18px; margin:8px 0 14px; font-size:0.9rem;">
        ${manifest.files.map((f) => `<li class="mono">${esc(f.path)} (${f.lines} lines)</li>`).join("")}
      </ul>
      <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px;">
        <a class="btn" href="${PAYPAL_URL}" target="_blank" rel="noopener">Pay $${PRICING.kitUsd} via PayPal</a>
        <a class="btn btn-ghost" href="${PAYMENT_PORTAL}" target="_blank" rel="noopener">WeChat / Alipay</a>
        <a class="btn btn-ghost" href="${HUB_URL}">All-10 Bundle ($59)</a>
      </div>
      <p class="mono" style="font-size:0.8rem;">Or send $${PRICING.kitUsd} USDC/USDT on Base/Arbitrum/Polygon/ETH/Optimism to <br/>${PAY_TO_ADDRESS}</p>
      <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:8px;">
        <select id="chainSel" style="width:140px;">
          ${Object.keys(EVM_PAYMENT_CHAINS).map((c) => `<option value="${c}">${c}</option>`).join("")}
        </select>
        <input id="txInput" placeholder="0x... txHash" style="flex:1; min-width:180px;" />
        <button type="button" onclick="verifyTx()">Unlock ZIP</button>
      </div>
      <div id="txOut" style="margin-top:10px;"></div>
    </div>
  </section>

  <section class="card">
    <h2>Supply-Chain & AI Slopsquatting Guides</h2>
    <div class="grid">
      ${DEPGUARD_GUIDES.map(
        (g) => `<div><a href="/guides/${esc(g.slug)}"><strong>${esc(g.title)}</strong></a><p style="font-size:0.86rem; margin-top:4px;">${esc(g.description)}</p></div>`
      ).join("")}
    </div>
  </section>

  <script>
    async function renderResult(resPromise) {
      const box = document.getElementById('scanOut');
      box.innerHTML = '<p>Scanning npm, PyPI & OSV.dev...</p>';
      const res = await resPromise;
      const d = await res.json();
      if (!res.ok) { box.innerHTML = '<p class="sev-HIGH">' + (d.message || d.error) + '</p>'; return; }
      const rows = (d.findings || []).map(f => '<tr><td class="sev-' + f.severity + '">' + f.severity + '</td><td class="mono">' + f.package + '</td><td>' + f.message + '</td></tr>').join('');
      const badgeMd = '[![DepGuard](' + location.origin + '/badge.svg?repo=' + encodeURIComponent(d.target) + ')](' + location.origin + '/report?repo=' + encodeURIComponent(d.target) + ')';
      box.innerHTML = '<div style="display:flex; gap:18px; align-items:center; flex-wrap:wrap; margin-bottom:10px;"><div class="score-big">' + d.grade + ' (' + d.score + '/100)</div><div><div><strong>Risk:</strong> ' + d.riskLevel + '</div><div><strong>Scanned:</strong> ' + d.scannedCount + ' packages · <strong>Phantom:</strong> ' + d.counts.phantomOrSlopsquatted + ' · <strong>OSV CVEs:</strong> ' + d.counts.vulnerablePackages + ' · <strong>Copyleft:</strong> ' + d.counts.copyleftPackages + '</div></div></div>' +
        (rows ? '<table><thead><tr><th>Severity</th><th>Package</th><th>Finding</th></tr></thead><tbody>' + rows + '</tbody></table>' : '<p class="ok-txt">Zero slopsquatting, CVE, or copyleft findings detected.</p>') +
        '<p class="mono" style="margin-top:10px; font-size:0.8rem;">README Badge: ' + badgeMd.replace(/</g,'&lt;') + '</p>';
    }
    function scanRepo() {
      const repo = document.getElementById('repoInput').value.trim();
      renderResult(fetch('/api/scan?repo=' + encodeURIComponent(repo)));
    }
    function scanManifest() {
      const manifest = document.getElementById('manifestInput').value;
      renderResult(fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ manifest }) }));
    }
    async function verifyTx() {
      const chain = document.getElementById('chainSel').value;
      const txHash = document.getElementById('txInput').value.trim();
      const out = document.getElementById('txOut');
      const r = await fetch('/api/verify-tx', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ chain, txHash }) });
      const d = await r.json();
      out.innerHTML = d.ok ? '<a class="btn" href="' + d.downloadUrl + '">Download ZIP Kit</a>' : '<span class="sev-HIGH">' + (d.reason || d.error) + '</span>';
    }
  </script>`;

  return layoutHtml({
    title: `${SERVICE_NAME} — AI Slopsquatting, OSV CVE & Copyleft License Scanner`,
    description:
      "Scan GitHub repos, package.json, and requirements.txt for AI slopsquatting packages, OSV.dev CVEs, typosquatting, and AGPL/GPL license traps.",
    canonicalUrl: `${baseUrl}/`,
    extraHead: `<script type="application/ld+json">${schemaJson}</script>`,
    bodyHtml,
  });
}

export function renderReportPage(report, baseUrl) {
  if (report.error) {
    return layoutHtml({
      title: `Report Error — ${SERVICE_NAME}`,
      description: report.error,
      canonicalUrl: `${baseUrl}/report`,
      bodyHtml: `<div class="card"><h1>Audit Failed</h1><p class="sev-HIGH">${esc(report.error)}</p><a class="btn" href="/">Back to Scanner</a></div>`,
    });
  }
  const badgeMd = `[![DepGuard](${baseUrl}/badge.svg?repo=${encodeURIComponent(report.target)})](${baseUrl}/report?repo=${encodeURIComponent(report.target)})`;
  const rows = (report.packages || [])
    .map(
      (p) =>
        `<tr><td class="mono">${esc(p.ecosystem)}</td><td class="mono">${esc(p.name)}</td><td class="mono">${esc(p.resolvedVersion || p.spec)}</td><td>${esc(p.license || "—")}</td><td>${p.osvAdvisories?.length ? esc(p.osvAdvisories.join(", ")) : "0"}</td><td>${p.flags?.length ? esc(p.flags.join(", ")) : '<span class="ok-txt">CLEAN</span>'}</td></tr>`
    )
    .join("");
  const bodyHtml = `
  <div class="card">
    <span class="pill">Shareable Supply-Chain Report</span>
    <h1>${esc(report.target)} — Grade ${esc(report.grade)} (${esc(report.score)}/100)</h1>
    <p>Risk Level: <strong>${esc(report.riskLevel)}</strong> · Dependencies scanned: ${esc(report.scannedCount)} · Phantom/Slopsquatted: ${esc(report.counts?.phantomOrSlopsquatted)} · OSV CVEs: ${esc(report.counts?.vulnerablePackages)}</p>
    <p><img src="/badge.svg?repo=${encodeURIComponent(report.target)}" alt="DepGuard Badge" /></p>
    <pre class="mono">${esc(badgeMd)}</pre>
    <table><thead><tr><th>Eco</th><th>Package</th><th>Version</th><th>License</th><th>OSV CVEs</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>
  </div>`;
  return layoutHtml({
    title: `${report.target} Supply-Chain Report (${report.grade}) — ${SERVICE_NAME}`,
    description: `Live DepGuard x402 supply-chain score ${report.score}/100 for ${report.target}.`,
    canonicalUrl: `${baseUrl}/report?repo=${encodeURIComponent(report.target)}`,
    bodyHtml,
  });
}

export function renderBadgeSvg(report) {
  const grade = String(report.grade || "?");
  const score = report.score !== undefined ? String(report.score) : "--";
  const color = grade === "A" ? "#10b981" : grade === "B" ? "#38bdf8" : grade === "C" ? "#f59e0b" : "#ef4444";
  const label = "depguard";
  const value = `${grade} ${score}/100`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="164" height="20" role="img" aria-label="${esc(label)}: ${esc(value)}">
  <rect width="74" height="20" rx="3" fill="#0f172a"/>
  <rect x="74" width="90" height="20" rx="3" fill="${color}"/>
  <text x="37" y="14" fill="#f8fafc" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(label)}</text>
  <text x="119" y="14" fill="#040812" font-weight="bold" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(value)}</text>
</svg>`;
}

export function renderGuidePage(guide, baseUrl) {
  const faqLd = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: [
      {
        "@type": "Question",
        name: guide.faqQ,
        acceptedAnswer: { "@type": "Answer", text: guide.faqA },
      },
    ],
  });
  const bodyHtml = `
  <article class="card">
    <span class="pill">${esc(guide.keyword)}</span>
    <h1>${esc(guide.title)}</h1>
    <p>${esc(guide.description)}</p>
    ${guide.bodyParagraphs.map((p) => `<p>${esc(p)}</p>`).join("")}
    <h2>FAQ</h2>
    <p><strong>${esc(guide.faqQ)}</strong></p>
    <p>${esc(guide.faqA)}</p>
    <div style="margin-top:18px; display:flex; gap:10px; flex-wrap:wrap;">
      <a class="btn" href="/">Run Free Scan Now</a>
      <a class="btn btn-ghost" href="/#kit">Get $19 CI Supply-Chain Kit</a>
    </div>
  </article>`;
  return layoutHtml({
    title: `${guide.title} — ${SERVICE_NAME}`,
    description: guide.description,
    canonicalUrl: `${baseUrl}/guides/${guide.slug}`,
    extraHead: `<script type="application/ld+json">${faqLd}</script>`,
    bodyHtml,
  });
}
