/**
 * Deterministic Supply-Chain Scanner for npm & PyPI:
 * - AI Slopsquatting (missing / <30d phantom packages)
 * - Typosquatting (Levenshtein distance <= 1 against top packages)
 * - Real-Time OSV.dev batch CVE lookup
 * - Copyleft / Commercial License Poisoning (AGPL/GPL/SSPL/LGPL/NC)
 * - Pinning & Install-Script Hygiene (*, latest, git+http, lifecycle hooks)
 */

const TOP_NPM_PACKAGES = [
  "lodash", "express", "react", "react-dom", "next", "typescript", "axios", "chalk",
  "commander", "debug", "dotenv", "zod", "ethers", "viem", "wagmi", "openai",
  "@anthropic-ai/sdk", "langchain", "tailwindcss", "vite", "eslint", "prettier",
  "jest", "vitest", "prisma", "drizzle-orm", "stripe", "uuid", "dayjs", "moment",
  "semver", "ws", "socket.io", "fastify", "hono", "cors", "helmet", "jsonwebtoken",
  "bcrypt", "bcryptjs", "nodemailer", "cheerio", "puppeteer", "playwright", "sharp",
  "multer", "yargs", "inquirer", "ora", "glob", "minimist", "rimraf", "tsup",
];

const TOP_PYPI_PACKAGES = [
  "requests", "numpy", "pandas", "fastapi", "uvicorn", "pydantic", "flask", "django",
  "openai", "anthropic", "langchain", "httpx", "aiohttp", "beautifulsoup4", "lxml",
  "pytest", "sqlalchemy", "boto3", "cryptography", "pyjwt", "pillow", "scipy",
  "scikit-learn", "torch", "transformers", "celery", "redis", "psycopg2", "click",
  "typer", "rich", "python-dotenv", "pyyaml", "setuptools", "urllib3",
];

const COPYLEFT_PATTERNS = [
  { rx: /\bAGPL(?:-[0-9.]+)?\b/i, severity: "HIGH", label: "AGPL strong copyleft" },
  { rx: /\bSSPL(?:-[0-9.]+)?\b/i, severity: "HIGH", label: "SSPL restrictive license" },
  { rx: /\bGPL(?:-[0-9.]+)?\b/i, severity: "HIGH", label: "GPL copyleft" },
  { rx: /\bLGPL(?:-[0-9.]+)?\b/i, severity: "MEDIUM", label: "LGPL weak copyleft" },
  { rx: /\bCC-BY-NC/i, severity: "HIGH", label: "Non-commercial license" },
  { rx: /\bUNLICENSED\b/i, severity: "MEDIUM", label: "Unlicensed / proprietary ambiguity" },
];

export function levenshtein(a, b) {
  const s = String(a || "").toLowerCase();
  const t = String(b || "").toLowerCase();
  if (s === t) return 0;
  if (Math.abs(s.length - t.length) > 2) return 99;
  const dp = Array.from({ length: s.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= t.length; j += 1) dp[0][j] = j;
  for (let i = 1; i <= s.length; i += 1) {
    for (let j = 1; j <= t.length; j += 1) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      let val = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        val = Math.min(val, dp[i - 2][j - 2] + 1);
      }
      dp[i][j] = val;
    }
  }
  return dp[s.length][t.length];
}

export function findTyposquatMatch(pkgName, ecosystem) {
  const clean = String(pkgName || "").toLowerCase().trim();
  const pool = ecosystem === "PyPI" ? TOP_PYPI_PACKAGES : TOP_NPM_PACKAGES;
  if (pool.includes(clean)) return null;
  for (const target of pool) {
    if (clean.length >= 4 && levenshtein(clean, target) === 1) {
      return target;
    }
  }
  return null;
}

export function normalizeSpecVersion(rawSpec) {
  const s = String(rawSpec || "").trim();
  const m = s.match(/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
  return m ? m[1] : null;
}

export function parsePackageJson(rawText) {
  const pkg = JSON.parse(rawText);
  const items = [];
  const buckets = [
    ["dependencies", pkg.dependencies || {}],
    ["devDependencies", pkg.devDependencies || {}],
    ["optionalDependencies", pkg.optionalDependencies || {}],
  ];
  for (const [section, map] of buckets) {
    if (!map || typeof map !== "object") continue;
    for (const [name, spec] of Object.entries(map)) {
      items.push({
        ecosystem: "npm",
        name: String(name).trim(),
        spec: String(spec || "").trim(),
        version: normalizeSpecVersion(spec),
        section,
      });
    }
  }
  const scripts = pkg.scripts && typeof pkg.scripts === "object" ? pkg.scripts : {};
  const installHooks = ["preinstall", "install", "postinstall"].filter((k) => Boolean(scripts[k]));
  return { items, rootLicense: pkg.license || null, installHooks };
}

export function parseRequirementsTxt(rawText) {
  const items = [];
  for (const rawLine of String(rawText || "").split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    if (/^(git\+|https?:\/\/)/i.test(line)) {
      items.push({ ecosystem: "PyPI", name: line, spec: line, version: null, section: "requirements", directUrl: true });
      continue;
    }
    const m = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*([=<>!~]{1,2}\s*([^\s;,]+))?/);
    if (m) {
      const name = m[1];
      const spec = m[2] ? m[2].replace(/\s+/g, "") : "*";
      items.push({
        ecosystem: "PyPI",
        name,
        spec,
        version: normalizeSpecVersion(spec),
        section: "requirements",
      });
    }
  }
  return { items, rootLicense: null, installHooks: [] };
}

export function parseManifestText(text, hintType = "") {
  const trimmed = String(text || "").trim();
  if (!trimmed) throw new Error("Manifest text is empty");
  if (hintType === "npm" || trimmed.startsWith("{")) {
    return parsePackageJson(trimmed);
  }
  return parseRequirementsTxt(trimmed);
}

export function parseGitHubTarget(input) {
  const raw = String(input || "").trim();
  if (!raw) return null;
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(raw)) {
    const [owner, repo] = raw.split("/");
    return { kind: "repo", owner, repo: repo.replace(/\.git$/i, "") };
  }
  let u;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  if (u.hostname === "raw.githubusercontent.com") {
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length < 4) return null;
    const file = parts[parts.length - 1];
    if (!["package.json", "requirements.txt"].includes(file)) return null;
    return { kind: "raw", url: u.toString(), file };
  }
  if (u.hostname === "github.com" || u.hostname === "www.github.com") {
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length < 2) return null;
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/i, "");
    if (parts.length >= 5 && parts[2] === "blob") {
      const branch = parts[3];
      const relPath = parts.slice(4).join("/");
      const file = parts[parts.length - 1];
      if (!["package.json", "requirements.txt"].includes(file)) return null;
      return {
        kind: "raw",
        url: `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${relPath}`,
        file,
      };
    }
    return { kind: "repo", owner, repo };
  }
  return null;
}

async function fetchTextSafe(url, fetchImpl = fetch, timeoutMs = 6000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      headers: { "User-Agent": "DepGuard-x402/1.0 (+https://depguard.psyverse.fun)" },
      signal: ctrl.signal,
    });
    if (!res.ok) return { ok: false, status: res.status, text: "" };
    return { ok: true, status: res.status, text: await res.text() };
  } catch (err) {
    return { ok: false, status: 0, error: err?.message || "fetch_failed", text: "" };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonSafe(url, options = {}, fetchImpl = fetch, timeoutMs = 6000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      ...options,
      headers: {
        "User-Agent": "DepGuard-x402/1.0 (+https://depguard.psyverse.fun)",
        ...(options.headers || {}),
      },
      signal: ctrl.signal,
    });
    if (!res.ok) return { ok: false, status: res.status, data: null };
    return { ok: true, status: res.status, data: await res.json() };
  } catch (err) {
    return { ok: false, status: 0, error: err?.message || "fetch_failed", data: null };
  } finally {
    clearTimeout(timer);
  }
}

async function inspectPackageRegistry(pkg, fetchImpl) {
  if (pkg.directUrl) {
    return { ...pkg, exists: true, status: "DIRECT_URL", license: "UNKNOWN", ageDays: null, hasInstallScript: false };
  }
  if (pkg.ecosystem === "npm") {
    const encoded = encodeURIComponent(pkg.name);
    const res = await fetchJsonSafe(`https://registry.npmjs.org/${encoded}`, {}, fetchImpl);
    if (res.status === 404) {
      return { ...pkg, exists: false, status: "NOT_FOUND", license: null, ageDays: null, hasInstallScript: false };
    }
    if (!res.ok || !res.data) {
      return { ...pkg, exists: null, status: "REGISTRY_ERROR", license: null, ageDays: null, hasInstallScript: false };
    }
    const latestTag = res.data["dist-tags"]?.latest;
    const latestMeta = latestTag && res.data.versions ? res.data.versions[latestTag] : null;
    const createdStr = res.data.time?.created;
    const ageDays = createdStr ? Math.floor((Date.now() - Date.parse(createdStr)) / 86400000) : null;
    const rawLic = latestMeta?.license || res.data.license;
    const license = typeof rawLic === "object" ? rawLic?.type || "UNKNOWN" : String(rawLic || "UNKNOWN");
    const scripts = latestMeta?.scripts || {};
    const hasInstallScript = Boolean(latestMeta?.hasInstallScript || scripts.preinstall || scripts.install || scripts.postinstall);
    return {
      ...pkg,
      exists: true,
      status: "PUBLISHED",
      latestVersion: latestTag || null,
      license,
      ageDays,
      hasInstallScript,
      deprecated: latestMeta?.deprecated || null,
    };
  }

  const encoded = encodeURIComponent(pkg.name);
  const res = await fetchJsonSafe(`https://pypi.org/pypi/${encoded}/json`, {}, fetchImpl);
  if (res.status === 404) {
    return { ...pkg, exists: false, status: "NOT_FOUND", license: null, ageDays: null, hasInstallScript: false };
  }
  if (!res.ok || !res.data) {
    return { ...pkg, exists: null, status: "REGISTRY_ERROR", license: null, ageDays: null, hasInstallScript: false };
  }
  const info = res.data.info || {};
  const classifiers = Array.isArray(info.classifiers) ? info.classifiers : [];
  const licClassifier = classifiers.find((c) => c.startsWith("License :: "));
  const license = info.license_expression || info.license || (licClassifier ? licClassifier.split("::").pop().trim() : "UNKNOWN");
  return {
    ...pkg,
    exists: true,
    status: "PUBLISHED",
    latestVersion: info.version || null,
    license: String(license || "UNKNOWN").slice(0, 80),
    ageDays: null,
    hasInstallScript: false,
    deprecated: null,
  };
}

async function queryOsvBatch(packages, fetchImpl) {
  const queryable = packages.filter((p) => !p.directUrl && p.exists !== false);
  if (!queryable.length) return [];
  const queries = queryable.map((p) => {
    const q = { package: { name: p.name, ecosystem: p.ecosystem } };
    if (p.version) q.version = p.version;
    else if (p.latestVersion) q.version = p.latestVersion;
    return q;
  });
  const res = await fetchJsonSafe(
    "https://api.osv.dev/v1/querybatch",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries }),
    },
    fetchImpl,
    7000
  );
  if (!res.ok || !Array.isArray(res.data?.results)) return [];
  return queryable.map((p, idx) => ({
    name: p.name,
    ecosystem: p.ecosystem,
    vulns: (res.data.results[idx]?.vulns || []).map((v) => v.id),
  }));
}

export async function runSupplyChainAudit({ repo, manifest, packages: explicitPackages, deep = false }, deps = {}) {
  const fetchImpl = deps.fetchImpl || fetch;
  let targetLabel = "inline-manifest";
  let items = [];
  let rootInstallHooks = [];
  let manifestSources = [];

  if (Array.isArray(explicitPackages) && explicitPackages.length > 0) {
    items = explicitPackages.slice(0, 40).map((p) => ({
      ecosystem: p.ecosystem === "PyPI" ? "PyPI" : "npm",
      name: String(p.name || "").trim(),
      spec: String(p.version || p.spec || "*").trim(),
      version: normalizeSpecVersion(p.version || p.spec),
      section: "explicit",
    }));
    targetLabel = "package-list";
    manifestSources.push("api-payload");
  } else if (manifest && String(manifest).trim()) {
    const parsed = parseManifestText(manifest);
    items = parsed.items;
    rootInstallHooks = parsed.installHooks;
    targetLabel = parsed.items[0]?.ecosystem === "PyPI" ? "requirements.txt" : "package.json";
    manifestSources.push("inline-manifest");
  } else if (repo && String(repo).trim()) {
    const parsedTarget = parseGitHubTarget(repo);
    if (!parsedTarget) {
      throw new Error("Invalid repo/URL: pass owner/repo or a public https://github.com/... URL");
    }
    if (parsedTarget.kind === "raw") {
      targetLabel = parsedTarget.url;
      const fetched = await fetchTextSafe(parsedTarget.url, fetchImpl);
      if (!fetched.ok) throw new Error(`Failed to fetch manifest (${fetched.status || fetched.error})`);
      const parsed = parseManifestText(fetched.text, parsedTarget.file === "package.json" ? "npm" : "PyPI");
      items = parsed.items;
      rootInstallHooks = parsed.installHooks;
      manifestSources.push(parsedTarget.file);
    } else {
      targetLabel = `${parsedTarget.owner}/${parsedTarget.repo}`;
      const branches = ["HEAD", "main", "master"];
      for (const br of branches) {
        const pkgRes = await fetchTextSafe(
          `https://raw.githubusercontent.com/${parsedTarget.owner}/${parsedTarget.repo}/${br}/package.json`,
          fetchImpl
        );
        if (pkgRes.ok) {
          const parsed = parsePackageJson(pkgRes.text);
          items.push(...parsed.items);
          rootInstallHooks.push(...parsed.installHooks);
          manifestSources.push(`${br}/package.json`);
          break;
        }
      }
      for (const br of branches) {
        const reqRes = await fetchTextSafe(
          `https://raw.githubusercontent.com/${parsedTarget.owner}/${parsedTarget.repo}/${br}/requirements.txt`,
          fetchImpl
        );
        if (reqRes.ok) {
          const parsed = parseRequirementsTxt(reqRes.text);
          items.push(...parsed.items);
          manifestSources.push(`${br}/requirements.txt`);
          break;
        }
      }
      if (!manifestSources.length) {
        throw new Error(`No package.json or requirements.txt found in ${targetLabel}`);
      }
    }
  } else {
    throw new Error("Provide repo (owner/repo or GitHub URL), manifest text, or packages list");
  }

  const cap = deep ? 40 : 25;
  const targetItems = items.slice(0, cap);
  const inspected = await Promise.all(targetItems.map((pkg) => inspectPackageRegistry(pkg, fetchImpl)));
  const osvResults = await queryOsvBatch(inspected, fetchImpl);
  const osvMap = new Map(osvResults.map((r) => [`${r.ecosystem}:${r.name}`, r.vulns]));

  const findings = [];
  let penalty = 0;

  if (rootInstallHooks.length) {
    penalty += 10;
    findings.push({
      id: "ROOT_INSTALL_HOOKS",
      severity: "MEDIUM",
      package: "(root)",
      ecosystem: "npm",
      message: `Root package.json defines lifecycle install hooks: ${rootInstallHooks.join(", ")}`,
      fix: "Review lifecycle scripts before publishing or running npm install in CI.",
    });
  }

  const analyzedPackages = inspected.map((pkg) => {
    const vulns = osvMap.get(`${pkg.ecosystem}:${pkg.name}`) || [];
    const typoTarget = findTyposquatMatch(pkg.name, pkg.ecosystem);
    const pkgFindings = [];

    if (pkg.exists === false) {
      penalty += 30;
      pkgFindings.push("SLOPSQUAT_NOT_FOUND");
      findings.push({
        id: "SLOPSQUAT_NOT_FOUND",
        severity: "CRITICAL",
        package: pkg.name,
        ecosystem: pkg.ecosystem,
        message: `${pkg.ecosystem} package '${pkg.name}' does not exist on the public registry (AI slopsquatting / takeover risk).`,
        fix: `Remove '${pkg.name}' immediately or verify the exact official package name before installing.`,
      });
    }
    if (typoTarget) {
      penalty += 25;
      pkgFindings.push("TYPOSQUAT_LOOKALIKE");
      findings.push({
        id: "TYPOSQUAT_LOOKALIKE",
        severity: "HIGH",
        package: pkg.name,
        ecosystem: pkg.ecosystem,
        message: `'${pkg.name}' is 1 edit away from popular ${pkg.ecosystem} package '${typoTarget}'.`,
        fix: `Confirm you did not intend '${typoTarget}'.`,
      });
    }
    if (pkg.ageDays !== null && pkg.ageDays < 30) {
      penalty += 15;
      pkgFindings.push("FRESH_PACKAGE_LT_30D");
      findings.push({
        id: "FRESH_PACKAGE_LT_30D",
        severity: "HIGH",
        package: pkg.name,
        ecosystem: pkg.ecosystem,
        message: `'${pkg.name}' was first published only ${pkg.ageDays} day(s) ago.`,
        fix: "Verify maintainer identity and source repository before trusting in production.",
      });
    }
    if (pkg.hasInstallScript) {
      penalty += 8;
      pkgFindings.push("NPM_INSTALL_SCRIPT");
      findings.push({
        id: "NPM_INSTALL_SCRIPT",
        severity: "MEDIUM",
        package: pkg.name,
        ecosystem: pkg.ecosystem,
        message: `'${pkg.name}' runs preinstall/install/postinstall scripts on npm install.`,
        fix: "Use npm install --ignore-scripts in untrusted CI or audit the script body.",
      });
    }
    if (vulns.length > 0) {
      penalty += Math.min(25, vulns.length * 10);
      pkgFindings.push("OSV_KNOWN_CVE");
      findings.push({
        id: "OSV_KNOWN_CVE",
        severity: "HIGH",
        package: pkg.name,
        ecosystem: pkg.ecosystem,
        message: `OSV.dev reports ${vulns.length} known advisory(s) for ${pkg.name}@${pkg.version || pkg.latestVersion}: ${vulns.slice(0, 4).join(", ")}`,
        fix: `Upgrade ${pkg.name} to a patched release and re-run OSV audit.`,
      });
    }
    for (const pat of COPYLEFT_PATTERNS) {
      if (pat.rx.test(String(pkg.license || ""))) {
        penalty += pat.severity === "HIGH" ? 15 : 7;
        pkgFindings.push("COPYLEFT_LICENSE");
        findings.push({
          id: "COPYLEFT_LICENSE",
          severity: pat.severity,
          package: pkg.name,
          ecosystem: pkg.ecosystem,
          message: `'${pkg.name}' carries license '${pkg.license}' (${pat.label}).`,
          fix: "Replace with MIT/Apache-2.0/BSD alternative or review with counsel before SaaS commercialization.",
        });
        break;
      }
    }
    if (pkg.directUrl || /^(?:\*|latest|git\+http:|http:\/\/)/i.test(pkg.spec)) {
      penalty += 12;
      pkgFindings.push("UNPINNED_OR_INSECURE_SPEC");
      findings.push({
        id: "UNPINNED_OR_INSECURE_SPEC",
        severity: "MEDIUM",
        package: pkg.name,
        ecosystem: pkg.ecosystem,
        message: `Dependency '${pkg.name}' uses unpinned or insecure spec '${pkg.spec}'.`,
        fix: "Pin exact semver ranges and commit lockfiles (package-lock.json / poetry.lock).",
      });
    }

    return {
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      spec: pkg.spec,
      resolvedVersion: pkg.version || pkg.latestVersion || null,
      exists: pkg.exists,
      license: pkg.license,
      ageDays: pkg.ageDays,
      hasInstallScript: pkg.hasInstallScript,
      osvAdvisories: vulns,
      flags: pkgFindings,
    };
  });

  const score = Math.max(0, Math.min(100, 100 - penalty));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const riskLevel =
    findings.some((f) => f.severity === "CRITICAL")
      ? "CRITICAL"
      : score < 60
        ? "HIGH"
        : score < 85
          ? "MEDIUM"
          : "LOW";

  return {
    mode: deep ? "deep_audit" : "quick_scan",
    target: targetLabel,
    manifestSources,
    totalDependenciesDetected: items.length,
    scannedCount: analyzedPackages.length,
    truncated: items.length > cap,
    score,
    grade,
    riskLevel,
    counts: {
      critical: findings.filter((f) => f.severity === "CRITICAL").length,
      high: findings.filter((f) => f.severity === "HIGH").length,
      medium: findings.filter((f) => f.severity === "MEDIUM").length,
      phantomOrSlopsquatted: analyzedPackages.filter((p) => p.exists === false).length,
      vulnerablePackages: analyzedPackages.filter((p) => p.osvAdvisories.length > 0).length,
      copyleftPackages: analyzedPackages.filter((p) => p.flags.includes("COPYLEFT_LICENSE")).length,
    },
    findings,
    packages: deep ? analyzedPackages : analyzedPackages.slice(0, 15),
    checkedAt: new Date().toISOString(),
  };
}
